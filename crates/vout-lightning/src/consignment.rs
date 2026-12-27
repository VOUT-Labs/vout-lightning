
use lightning::sign::EntropySource;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedConsignment {
    pub token: String,
    pub url: String,
}

pub struct ConsignmentDirectory {
    directory: PathBuf,
    base_url: String,
}

impl ConsignmentDirectory {
    pub fn new(directory: impl Into<PathBuf>, base_url: impl Into<String>) -> Self {
        let base_url = base_url.into();
        Self {
            directory: directory.into(),
            base_url: base_url.trim_end_matches('/').to_owned(),
        }
    }

    pub fn reserve(&self, entropy: &dyn EntropySource) -> PublishedConsignment {
        let token = hex(&entropy.get_secure_random_bytes());
        PublishedConsignment {
            url: format!("{}/{token}", self.base_url),
            token,
        }
    }

    pub fn fulfil(
        &self,
        reserved: &PublishedConsignment,
        consignment: &[u8],
    ) -> Result<(), std::io::Error> {
        std::fs::create_dir_all(&self.directory)?;
        let final_path = self
            .path_for(&reserved.token)
            .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "not a servable token"))?;
        let staging = final_path.with_extension("partial");
        std::fs::write(&staging, consignment)?;
        std::fs::rename(&staging, &final_path)
    }

    pub fn publish(
        &self,
        entropy: &dyn EntropySource,
        consignment: &[u8],
    ) -> Result<PublishedConsignment, std::io::Error> {
        let reserved = self.reserve(entropy);
        self.fulfil(&reserved, consignment)?;
        Ok(reserved)
    }

    pub fn fetch(&self, token: &str) -> Option<Vec<u8>> {
        std::fs::read(self.path_for(token)?).ok()
    }

    pub fn withdraw(&self, token: &str) -> Result<(), std::io::Error> {
        let Some(path) = self.path_for(token) else {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "not a servable token",
            ));
        };
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn path_for(&self, token: &str) -> Option<PathBuf> {
        if !is_token(token) {
            return None;
        }
        Some(self.directory.join(format!("{token}.rgb")))
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

fn is_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).expect("a nibble is one hex digit"));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).expect("a nibble is one hex digit"));
    }
    out
}

const MAX_REQUEST_BYTES: usize = 8 * 1024;

const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub async fn serve_consignments(
    directory: std::sync::Arc<ConsignmentDirectory>,
    listener: tokio::net::TcpListener,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        let directory = directory.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(REQUEST_TIMEOUT, answer(directory, stream)).await;
        });
    }
}

async fn answer(
    directory: std::sync::Arc<ConsignmentDirectory>,
    mut stream: tokio::net::TcpStream,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut request = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    while !request.contains(&b'\n') && request.len() < MAX_REQUEST_BYTES {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
    }

    let line = String::from_utf8_lossy(&request);
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();

    let body = (method == "GET")
        .then(|| path.strip_prefix('/'))
        .flatten()
        .and_then(|token| directory.fetch(token));

    let response = match body {
        Some(bytes) => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            [head.into_bytes(), bytes].concat()
        }
        None => {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    };
    stream.write_all(&response).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightning::sign::KeysManager;
    use std::sync::Arc;

    fn entropy() -> KeysManager {
        KeysManager::new(&[0x33; 32], 1_700_000_000, 0, true)
    }

    fn directory(dir: &Path) -> ConsignmentDirectory {
        ConsignmentDirectory::new(dir.join("consignments"), "https://ln.example.invalid/c/")
    }

    #[test]
    fn a_published_consignment_comes_back_under_the_url_it_was_given() {
        let dir = tempfile::tempdir().unwrap();
        let directory = directory(dir.path());
        let keys = entropy();

        let published = directory.publish(&keys, b"consignment bytes").unwrap();

        assert_eq!(
            published.url,
            format!("https://ln.example.invalid/c/{}", published.token)
        );
        assert!(is_token(&published.token), "{}", published.token);
        assert_eq!(
            directory.fetch(&published.token).as_deref(),
            Some(&b"consignment bytes"[..])
        );
    }

    #[test]
    fn two_channels_never_share_a_url() {
        let dir = tempfile::tempdir().unwrap();
        let directory = directory(dir.path());
        let keys = entropy();

        let first = directory.publish(&keys, b"a").unwrap();
        let second = directory.publish(&keys, b"b").unwrap();

        assert_ne!(first.token, second.token);
        assert_eq!(directory.fetch(&first.token).as_deref(), Some(&b"a"[..]));
        assert_eq!(directory.fetch(&second.token).as_deref(), Some(&b"b"[..]));
    }

    #[test]
    fn nothing_outside_the_directory_is_reachable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret"), b"not a consignment").unwrap();
        let directory = directory(dir.path());

        for attempt in [
            "../secret",
            "../../secret",
            "..%2Fsecret",
            "/etc/passwd",
            "",
            "..",
            ".",
            &"a".repeat(63),
            &"a".repeat(65),
            &"A".repeat(64),
            &"g".repeat(64),
        ] {
            assert!(
                directory.fetch(attempt).is_none(),
                "{attempt} must not resolve"
            );
            assert!(
                directory.path_for(attempt).is_none(),
                "{attempt} must not name a path"
            );
        }
    }

    #[test]
    fn a_reserved_url_serves_nothing_until_it_is_fulfilled() {
        let dir = tempfile::tempdir().unwrap();
        let directory = directory(dir.path());

        let reserved = directory.reserve(&entropy());
        assert!(
            directory.fetch(&reserved.token).is_none(),
            "nothing is served yet"
        );

        directory.fulfil(&reserved, b"consignment bytes").unwrap();

        assert_eq!(
            directory.fetch(&reserved.token).as_deref(),
            Some(&b"consignment bytes"[..])
        );
        assert_eq!(
            reserved.url,
            format!("https://ln.example.invalid/c/{}", reserved.token)
        );
    }

    #[test]
    fn a_withdrawn_consignment_stops_being_served() {
        let dir = tempfile::tempdir().unwrap();
        let directory = directory(dir.path());
        let published = directory.publish(&entropy(), b"consignment bytes").unwrap();

        directory.withdraw(&published.token).unwrap();

        assert!(directory.fetch(&published.token).is_none());
        directory.withdraw(&published.token).unwrap();
        assert!(directory.withdraw("not a token").is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_server_answers_the_url_and_nothing_else() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let directory = Arc::new(directory(dir.path()));
        let published = directory.publish(&entropy(), b"consignment bytes").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(serve_consignments(directory, listener));

        async fn request(address: std::net::SocketAddr, line: &str) -> String {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream
                .write_all(format!("{line}\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).await.unwrap();
            String::from_utf8_lossy(&answer).to_string()
        }

        let found = request(address, &format!("GET /{} HTTP/1.1", published.token)).await;
        assert!(found.starts_with("HTTP/1.1 200 OK"), "{found}");
        assert!(found.ends_with("consignment bytes"), "{found}");

        for line in [
            &format!("GET /{} HTTP/1.1", "f".repeat(64)),
            &"GET /../secret HTTP/1.1".to_owned(),
            &"GET / HTTP/1.1".to_owned(),
            &format!("POST /{} HTTP/1.1", published.token),
            &format!("HEAD /{} HTTP/1.1", published.token),
        ] {
            let refused = request(address, line).await;
            assert!(
                refused.starts_with("HTTP/1.1 404 Not Found"),
                "{line} -> {refused}"
            );
        }

        serving.abort();
    }
}
