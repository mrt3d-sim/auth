use std::{
    env,
    error::Error,
    io::{self, IsTerminal, Read},
    process::ExitCode,
    time::Duration,
};

use auth::{
    accounts::{self, NewAccount},
    config::Config,
    keys::{self, Keys, SigningKey},
    log::JsonLines,
};
use console::Term;
use sqlx::{PgPool, postgres::PgPoolOptions};
use time::OffsetDateTime;
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::oneshot,
    time::sleep,
};
use uuid::Uuid;

const USAGE: &str = "usage:
  auth                                  serve
  auth user create --login <name> --role <role> [--role <role>] [--email <address>] [--name <name>]
  auth user set-credentials --login <name>
                                        both ask for the password, or read one line from stdin
  auth user import-cms                  copy the accounts of cms, once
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
            let pool = open_database(&config).await?;
            accounts::set_credentials(&pool, login, password).await?;
            println!(
                "The password of {login} is replaced, and all sessions of this account ended."
            );
            Ok(())
        }
        ["user", "import-cms"] => {
            let done = accounts::import_cms(&open_database(&config?).await?).await?;
            let list = |logins: &[String]| match logins {
                [] => "none".into(),
                logins => logins.join(", "),
            };
            println!("Copied from cms: {}.", list(&done.copied));
            println!("Already here, not changed: {}.", list(&done.skipped));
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
    let pool = open_database(&config).await?;
    let login = accounts::create(&pool, new, password).await?;
    println!(
        "Account {login} is ready, with the role {}.",
        roles.join(", ")
    );
    Ok(())
}

/// Prints nothing but the token, because scripts read it.
async fn mint(config: Config, login: &str) -> Outcome {
    if config.signing_key.is_none() {
        return Err(
            "AUTH_SIGNING_KEY is not set, so the running service made a key that this command \
             does not know; set one that `auth key generate` printed and start the service again"
                .into(),
        );
    }
    let pool = open_database(&config).await?;
    let keys = signing_keys(config.signing_key, None, &config.public_origin)?;
    let person = accounts::for_token(&pool, login).await?;
    let ends = OffsetDateTime::now_utc() + Duration::from_secs(600);
    // No session has this id, so `auth` itself does not accept the token.
    println!("{}", keys.sign(&person, Uuid::new_v4(), ends)?);
    Ok(())
}

fn signing_keys(
    key: Option<SigningKey>,
    previous: Option<&SigningKey>,
    issuer: &str,
) -> Result<Keys, Box<dyn Error>> {
    let key = match key {
        Some(key) => key,
        None => {
            tracing::warn!(
                "AUTH_SIGNING_KEY is not set; made a key that lasts until the service stops"
            );
            SigningKey::parse(&keys::generate()?).ok_or("cannot read the new signing key")?
        }
    };
    Ok(Keys::new(key, previous, issuer)?)
}

async fn serve(config: Result<Config, &'static str>) -> Outcome {
    let mut config = config?;
    let mut stop = Box::pin(stop_signal());

    let pool = tokio::select! {
        pool = open_database(&config) => pool?,
        () = &mut stop => return Ok(()),
    };
    let (key, previous) = (config.signing_key.take(), config.previous_key.take());
    let keys = signing_keys(key, previous.as_ref(), &config.public_origin)?;
    let addr = config.addr;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    tracing::info!(addr = %listener.local_addr()?, "listening");

    let (stopping, stopped) = oneshot::channel();
    let server = axum::serve(listener, auth::router(pool, config, keys)).with_graceful_shutdown(
        async move {
            stop.await;
            let _ = stopping.send(());
        },
    );
    // Axum alone would wait forever for a client that never finishes its request.
    tokio::select! {
        result = server.into_future() => result?,
        () = async { let _ = stopped.await; sleep(SHUTDOWN_TIMEOUT).await } => {
            tracing::warn!("closed the connections that were still open");
        }
    }
    Ok(())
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
async fn open_database(config: &Config) -> Result<PgPool, String> {
    let pool = PgPool::connect_with(config.postgres.clone())
        .await
        .map_err(|e| format!("cannot connect to PostgreSQL: {e}"))?;
    auth::migrate(&pool)
        .await
        .map_err(|e| format!("cannot run the migrations: {e}"))?;
    pool.close().await;
    // From here on a request waits, and 30 s is too long for that.
    Ok(PgPoolOptions::new()
        .acquire_timeout(auth::ANSWER_TIMEOUT)
        .connect_lazy_with(config.postgres.clone()))
}

async fn stop_signal() {
    let mut terminate = signal(SignalKind::terminate()).expect("install the SIGTERM handler");
    let mut interrupt = signal(SignalKind::interrupt()).expect("install the SIGINT handler");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}
