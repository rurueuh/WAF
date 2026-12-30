use bumpalo::Bump;

pub struct Scratch {
    bump: Bump,
}

impl Scratch {
    pub fn new() -> Self {
        Self { bump: Bump::new() }
    }

    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            bump: Bump::with_capacity(bytes),
        }
    }

    #[inline(always)]
    pub fn bump(&self) -> &Bump {
        &self.bump
    }

    #[inline]
    pub fn alloc_bytes<'b>(&'b self, src: &[u8]) -> &'b [u8] {
        self.bump.alloc_slice_copy(src)
    }

    #[inline]
    pub fn reset(&mut self) {
        self.bump.reset();
    }

    pub fn reserve(&mut self, bytes: usize) {
        if self.bump.allocated_bytes() < bytes {
            self.bump = Bump::with_capacity(bytes);
        }
    }

    pub fn allocated_bytes(&self) -> usize {
        self.bump.allocated_bytes()
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}
