use std::{
    env,
    error::Error,
    io::{self, IsTerminal, Read},
    net::SocketAddr,
    path::Path,
    process::ExitCode,
    time::Duration,
};

use auth::{
    App,
    accounts::{self, NewAccount},
    config::Config,
    events,
    keys::{self, Keys, SigningKey},
    log::JsonLines,
};
use console::Term;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::watch,
    time::sleep,
};

const USAGE: &str = "usage:
  auth                                  serve
  auth user create --login <name> --role <role> [--role <role>] [--email <address>] [--name <name>]
  auth user set-credentials --login <name>
                                        both ask for the password, or read one line from stdin
  auth token mint --login <name>        print an access token for 10 minutes
  auth key generate                     print a new signing key for AUTH_SIGNING_KEY";
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

type Outcome = Result<(), Box<dyn Error>>;

#[tokio::main]
async fn main() -> ExitCode {
    // Before logging starts: SQLx logs unknown DSN parameters together with their values.
    let config = Config::new(|name| env::var(name).ok());
    let arguments: Vec<String> = env::args_os()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    if !arguments.is_empty() {
        // A command answers a person or a script on stdout; only trouble is logged, elsewhere.
        let log = tracing_subscriber::fmt().event_format(JsonLines);
        log.with_writer(io::stderr)
            .with_max_level(tracing::Level::WARN)
            .init();
        return match command(&arguments, config).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("auth: {error}");
                ExitCode::FAILURE
            }
        };
    }
    tracing_subscriber::fmt().event_format(JsonLines).init();
    match serve(config).await {
        Ok(()) => {
            tracing::info!("stopped");
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!(%error, "auth failed");
            ExitCode::FAILURE
        }
    }
}

async fn command(arguments: &[&str], config: Result<Config, &'static str>) -> Outcome {
    match arguments {
        ["user", "create", options @ ..] => create_user(config?, options).await,
        ["user", "set-credentials", "--login", login] => {
            let config = config?;
            let password = read_password()?;
            let pool = open_database(&config.postgres).await?;
            let event = accounts::set_credentials(&pool, login, password).await?;
            println!(
                "The password of {login} is replaced, and all sessions of this account ended."
            );
            let told = match &config.amqp {
                Some(address) => events::send_now(address, &event).await,
                None => false,
            };
            println!(
                "{}",
                match told {
                    true => "The other services were told to refuse its access tokens from before.",
                    false =>
                        "The other services were not told: AUTH_AMQP_URL is not set, or RabbitMQ does not answer. \
                         They may accept its access tokens from before for up to 10 minutes.",
                }
            );
            Ok(())
        }
        ["token", "mint", "--login", login] => mint(config?, login).await,
        ["key", "generate"] => {
            println!("{}", keys::generate()?);
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

async fn create_user(config: Config, options: &[&str]) -> Outcome {
    let (mut login, mut email, mut name, mut roles) = (None, None, "", Vec::new());
    for option in options.chunks(2) {
        match option {
            ["--login", value] => login = Some(*value),
            ["--email", value] => email = Some(*value),
            ["--name", value] => name = value,
            ["--role", value] => roles.push(*value),
            _ => return Err(USAGE.into()),
        }
    }
    let new = NewAccount {
        login: login.ok_or(USAGE)?,
        display_name: name,
        email,
        roles: &roles,
    };
    let password = read_password()?;
    let pool = open_database(&config.postgres).await?;
    let login = accounts::create(&pool, new, password).await?;
    println!(
        "Account {login} is ready, with the role {}.",
        roles.join(", ")
    );
    Ok(())
}

/// Prints nothing but the token, because scripts read it.
async fn mint(mut config: Config, login: &str) -> Outcome {
    let key = provided_key(&mut config).ok_or(
        "there is no signing key that the running service has too; set AUTH_SIGNING_KEY to one \
         that `auth key generate` printed and start the service again",
    )?;
    let keys = Keys::new(key, None, &config.public_origin)?;
    let pool = open_database(&config.postgres).await?;
    let (person, session, ends) = accounts::for_token(&pool, login).await?;
    println!("{}", keys.sign(&person, session, ends)?);
    Ok(())
}

/// From the environment, or from the file that a volume or an earlier start brought.
fn provided_key(config: &mut Config) -> Option<SigningKey> {
    let kept = || SigningKey::parse(&keys::read_kept(config.key_file.as_deref()?)?);
    config.signing_key.take().or_else(kept)
}

fn made_key(file: Option<&Path>) -> Result<SigningKey, Box<dyn Error>> {
    let key = match file {
        Some(file) => keys::kept(file)?,
        None => {
            tracing::warn!(
                "AUTH_SIGNING_KEY is not set; made a key that lasts until the service stops"
            );
            keys::generate()?
        }
    };
    Ok(SigningKey::parse(&key).ok_or("cannot read the new signing key")?)
}

async fn serve(config: Result<Config, &'static str>) -> Outcome {
    let mut config = config?;
    let key = match provided_key(&mut config) {
        Some(key) => key,
        None if config.dev_mode => made_key(config.key_file.as_deref())?,
        None => {
            return Err(
                "there is no signing key: set AUTH_SIGNING_KEY to one that `auth key generate` printed, or put it \
                 into the file AUTH_KEY_FILE; on a machine for development, AUTH_DEV_MODE=true makes one"
                    .into(),
            );
        }
    };
    let mut stop = Box::pin(stop_signal());

    let pool = tokio::select! {
        pool = open_database(&config.postgres) => pool?,
        () = &mut stop => return Ok(()),
    };
    let previous = config.previous_key.take();
    let keys = Keys::new(key, previous.as_ref(), &config.public_origin)?;
    let listener = listen(config.addr).await?;
    let grpc_listener = listen(config.grpc_addr).await?;
    tracing::info!(addr = %grpc_listener.local_addr()?, "listening for gRPC");
    tracing::info!(addr = %listener.local_addr()?, "listening");

    let (stopping, stopped) = watch::channel(false);
    let told = |mut stopped: watch::Receiver<bool>| async move {
        // An error means that nobody can tell any more, so it is over too.
        let _ = stopped.wait_for(|stopped| *stopped).await;
    };
    let app = App::new(pool, config, keys, 1);
    let grpc = axum::serve(grpc_listener, auth::grpc(app.clone()))
        .with_graceful_shutdown(told(stopped.clone()));
    let service = auth::router(app).into_make_service_with_connect_info::<SocketAddr>();
    let server = axum::serve(listener, service).with_graceful_shutdown(told(stopped.clone()));
    tokio::spawn(async move {
        stop.await;
        let _ = stopping.send(true);
    });
    // Axum alone would wait forever for a client that never finishes its request.
    tokio::select! {
        result = async { tokio::try_join!(server.into_future(), grpc.into_future()) } => { result?; }
        () = async { told(stopped).await; sleep(SHUTDOWN_TIMEOUT).await } => {
            tracing::warn!("closed the connections that were still open");
        }
    }
    Ok(())
}

async fn listen(addr: SocketAddr) -> Result<TcpListener, String> {
    let listener = TcpListener::bind(addr).await;
    listener.map_err(|e| format!("cannot listen on {addr}: {e}"))
}

/// Asks twice without showing it on a terminal; otherwise one line from stdin, without its line end.
fn read_password() -> Result<String, Box<dyn Error>> {
    if io::stdin().is_terminal() {
        let terminal = Term::stderr();
        let ask = |text: &str| {
            terminal.write_str(text)?;
            terminal.read_secure_line()
        };
        let password = ask("Password (15 to 256 characters, not shown): ")?;
        if ask("The same again: ")? != password {
            return Err("the two entries differ; nothing was changed".into());
        }
        return Ok(password);
    }
    let mut text = String::new();
    io::stdin().read_to_string(&mut text)?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    Ok(text.strip_suffix('\r').unwrap_or(text).to_owned())
}

/// SQLx retries a refused connection for 30 s (its default acquire timeout), then gives up.
async fn open_database(postgres: &PgConnectOptions) -> Result<PgPool, String> {
    let pool = PgPool::connect_with(postgres.clone())
        .await
        .map_err(|e| format!("cannot connect to PostgreSQL: {e}"))?;
    auth::migrate(&pool)
        .await
        .map_err(|e| format!("cannot run the migrations: {e}"))?;
    pool.close().await;
    // From here on a request waits, and 30 s is too long for that.
    Ok(PgPoolOptions::new()
        .acquire_timeout(auth::ANSWER_TIMEOUT)
        .connect_lazy_with(postgres.clone()))
}

async fn stop_signal() {
    let mut terminate = signal(SignalKind::terminate()).expect("install the SIGTERM handler");
    let mut interrupt = signal(SignalKind::interrupt()).expect("install the SIGINT handler");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}
