use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    Incomplete,
    InvalidRequestLine,
    UnsupportedMethod(String),
    UnsupportedVersion(String),
    InvalidPath(String),
    InvalidHeader(String),
    MissingHostHeader,
    InvalidStatusLine,
    InvalidContentLength(String),
    BodyLengthMismatch { expected: usize, actual: usize },
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => write!(f, "incomplete HTTP message"),
            Self::InvalidRequestLine => write!(f, "invalid HTTP request line"),
            Self::UnsupportedMethod(m) => write!(f, "unsupported HTTP method: {m}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HTTP version: {v}"),
            Self::InvalidPath(p) => write!(f, "invalid request path: {p}"),
            Self::InvalidHeader(h) => write!(f, "invalid header line: {h}"),
            Self::MissingHostHeader => write!(f, "missing required Host header"),
            Self::InvalidStatusLine => write!(f, "invalid HTTP status line"),
            Self::InvalidContentLength(v) => write!(f, "invalid Content-Length: {v}"),
            Self::BodyLengthMismatch { expected, actual } => {
                write!(f, "body length mismatch: Content-Length={expected}, actual={actual}")
            }
        }
    }
}

impl std::error::Error for HttpError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub version: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parses a minimal `GET /path HTTP/1.1\r\nHost: ...\r\n\r\n` request.
pub fn parse_request(raw: &[u8]) -> Result<HttpRequest, HttpError> {
    let end = find_header_end(raw).ok_or(HttpError::Incomplete)?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| HttpError::InvalidRequestLine)?;
    let mut lines = head.split("\r\n");

    let req_line = lines.next().ok_or(HttpError::InvalidRequestLine)?;
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or(HttpError::InvalidRequestLine)?;
    let path = parts.next().ok_or(HttpError::InvalidRequestLine)?;
    let version = parts.next().ok_or(HttpError::InvalidRequestLine)?;
    if parts.next().is_some() {
        return Err(HttpError::InvalidRequestLine);
    }
    if method != "GET" {
        return Err(HttpError::UnsupportedMethod(method.to_string()));
    }
    if !path.starts_with('/') {
        return Err(HttpError::InvalidPath(path.to_string()));
    }
    if version != "HTTP/1.1" {
        return Err(HttpError::UnsupportedVersion(version.to_string()));
    }

    let mut headers = Vec::new();
    let mut host = None;
    for line in lines {
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| HttpError::InvalidHeader(line.to_string()))?;
        let name = name.trim();
        let val = val.trim();
        if name.is_empty() || name.contains(' ') {
            return Err(HttpError::InvalidHeader(line.to_string()));
        }
        if name.eq_ignore_ascii_case("host") {
            if val.is_empty() {
                return Err(HttpError::InvalidHeader(line.to_string()));
            }
            host = Some(val.to_string());
        }
        headers.push((name.to_string(), val.to_string()));
    }

    let host = host.ok_or(HttpError::MissingHostHeader)?;
    Ok(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        version: version.to_string(),
        host,
        headers,
    })
}

pub fn format_ok_response(content_type: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, HttpError> {
    let end = find_header_end(raw).ok_or(HttpError::Incomplete)?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| HttpError::InvalidStatusLine)?;
    let mut lines = head.split("\r\n");

    let status_line = lines.next().ok_or(HttpError::InvalidStatusLine)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or(HttpError::InvalidStatusLine)?;
    let code_str = parts.next().ok_or(HttpError::InvalidStatusLine)?;
    let reason = parts.next().unwrap_or("");
    if version != "HTTP/1.1" {
        return Err(HttpError::UnsupportedVersion(version.to_string()));
    }
    let status = code_str.parse::<u16>().map_err(|_| HttpError::InvalidStatusLine)?;

    let mut headers = Vec::new();
    let mut content_len = None;
    for line in lines {
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| HttpError::InvalidHeader(line.to_string()))?;
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_len = Some(
                val.parse::<usize>()
                    .map_err(|_| HttpError::InvalidContentLength(val.to_string()))?,
            );
        }
        headers.push((name.to_string(), val.to_string()));
    }

    let body = &raw[end + 4..];
    if let Some(expected) = content_len
        && body.len() != expected
    {
        return Err(HttpError::BodyLengthMismatch { expected, actual: body.len() });
    }

    Ok(HttpResponse {
        version: version.to_string(),
        status,
        reason: reason.to_string(),
        headers,
        body: body.to_vec(),
    })
}
