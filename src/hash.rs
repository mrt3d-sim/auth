//! argon2id. One hash takes 64 MiB, so it runs on a blocking thread and only two run at once.

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use tokio::{sync::Semaphore, task::spawn_blocking};

/// More than OWASP asks for (19 MiB, 2 rounds).
const MEMORY_KIB: u32 = 64 * 1024;
const ROUNDS: u32 = 3;

static RUNNING: Semaphore = Semaphore::const_new(2);

pub async fn create(password: String) -> Result<String, String> {
    run(move || {
        let params = Params::new(MEMORY_KIB, ROUNDS, 1, None).map_err(|e| e.to_string())?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password(password.as_bytes())
            .map(|hash| hash.to_string())
            .map_err(|e| e.to_string())
    })
    .await
}

/// Without a hash (unknown login) this does the same work and returns false.
pub async fn verify(password: String, hash: Option<String>) -> bool {
    run(move || {
        let known = hash.is_some();
        let hash = hash.unwrap_or_else(nobody);
        // The cost is taken from the hash.
        let correct = PasswordHash::new(&hash).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        });
        correct && known
    })
    .await
}

/// A well-formed hash with today's cost that fits no known password.
fn nobody() -> String {
    let (salt, output) = ("A".repeat(22), "A".repeat(43));
    format!("$argon2id$v=19$m={MEMORY_KIB},t={ROUNDS},p=1${salt}${output}")
}

async fn run<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let permit = RUNNING.acquire().await.expect("never closed");
    // The permit moves along: the work goes on when the client hangs up.
    let work = move || {
        let _permit = permit;
        work()
    };
    spawn_blocking(work).await.expect("hashing does not panic")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_hash_fits_only_its_password() {
        let hash = create("correct horse".into()).await.unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"),
            "{hash}"
        );
        assert_ne!(hash, create("correct horse".into()).await.unwrap());
        assert!(verify("correct horse".into(), Some(hash.clone())).await);
        assert!(!verify("correct horsf".into(), Some(hash)).await);
        assert!(!verify("correct horse".into(), None).await);
    }

    #[test]
    fn an_unknown_login_costs_the_same() {
        let nobody = nobody();
        let hash = PasswordHash::new(&nobody).unwrap();
        assert_eq!(hash.hash.unwrap().len(), 32);
        assert_eq!(hash.salt.unwrap().len(), 16);
        assert!(hash.to_string().contains("m=65536,t=3,p=1"));
    }
}
