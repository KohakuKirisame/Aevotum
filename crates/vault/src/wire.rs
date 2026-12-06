use crate::{Error, Result};

/// All readers borrow a size-checked input. Never allocate from a wire length.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);
impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(n).ok_or(Error::Format)?;
        self.0 = rest;
        Ok(part)
    }
    pub(crate) fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Format)
    }
    pub(crate) fn magic(&mut self, magic: &[u8]) -> Result<()> {
        if self.take(magic.len())? == magic {
            Ok(())
        } else {
            Err(Error::Unsupported)
        }
    }
    pub(crate) fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let size = u32::from_be_bytes(self.fixed()?) as usize;
        if size > max {
            return Err(Error::Limit);
        }
        self.take(size)
    }
    pub(crate) fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Format)
        }
    }
}
pub(crate) fn write_blob(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    out.extend_from_slice(
        &u32::try_from(data.len())
            .map_err(|_| Error::Limit)?
            .to_be_bytes(),
    );
    out.extend_from_slice(data);
    Ok(())
}
