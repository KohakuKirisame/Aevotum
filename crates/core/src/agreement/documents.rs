use super::*;
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OPENING_BYTES: usize = MAX_DOCUMENT_BYTES + 8192;
const MAX_FILES: usize = 16;
const OPENING: &[u8] = b"AEVOTUM/PRIVATE_OPENING/v1\n";

pub struct Document {
    pub name: String,
    pub media_type: String,
    pub data: Vec<u8>,
}
pub struct Opening {
    pub blind: [u8; 32],
    pub files: Vec<Document>,
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.+".contains(&c))
}
impl Opening {
    fn check(&self) -> Result<(), Error> {
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err(Error::ResourceLimit);
        }
        let mut size = 0usize;
        for (i, f) in self.files.iter().enumerate() {
            size = size.checked_add(f.data.len()).ok_or(Error::ResourceLimit)?;
            if size > MAX_DOCUMENT_BYTES {
                return Err(Error::ResourceLimit);
            }
            if !token(&f.name)
                || f.name == "."
                || f.name == ".."
                || f.media_type.len() > 96
                || !f
                    .media_type
                    .split_once('/')
                    .is_some_and(|(a, b)| token(a) && token(b))
                || self.files[..i].iter().any(|other| other.name == f.name)
            {
                return Err(Error::MalformedEncoding);
            }
        }
        Ok(())
    }
    pub fn commitment(&self) -> Result<Digest, Error> {
        self.check()?;
        let manifest = self
            .files
            .iter()
            .map(|f| {
                record(vec![
                    bytes(f.name.as_bytes()),
                    bytes(f.media_type.as_bytes()),
                    uint(f.data.len() as u64),
                    bytes(&Sha3_384::digest(&f.data)),
                ])
            })
            .collect();
        hash_value(
            b"AEVOTUM/DOC/v1",
            vec![bytes(&self.blind), Value::Array(manifest)],
        )
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut parts = vec![self.blind.as_slice()];
        for f in &self.files {
            parts.extend([
                f.name.as_bytes(),
                f.media_type.as_bytes(),
                f.data.as_slice(),
            ]);
        }
        frame(OPENING, &parts, MAX_OPENING_BYTES)
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let parts = unframe(OPENING, input, MAX_OPENING_BYTES, 1 + 3 * MAX_FILES)?;
        let (blind, files) = parts.split_first().ok_or(Error::MalformedEncoding)?;
        let (chunks, remainder) = files.as_chunks::<3>();
        if !remainder.is_empty() {
            return Err(Error::MalformedEncoding);
        }
        let mut result = Self {
            blind: (*blind).try_into().map_err(|_| Error::MalformedEncoding)?,
            files: Vec::new(),
        };
        for f in chunks {
            if f[0].len() > 96 || f[1].len() > 96 {
                return Err(Error::ResourceLimit);
            }
            let text = |v: &[u8]| {
                std::str::from_utf8(v)
                    .map(str::to_owned)
                    .map_err(|_| Error::MalformedEncoding)
            };
            result.files.push(Document {
                name: text(f[0])?,
                media_type: text(f[1])?,
                data: f[2].to_vec(),
            });
        }
        result.check()?;
        Ok(result)
    }
}
