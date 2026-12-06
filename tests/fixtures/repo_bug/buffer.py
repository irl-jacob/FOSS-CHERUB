# tests/fixtures/repo_bug/buffer.py
"""Buffer utility with off-by-one bug."""

class CircularBuffer:
    def __init__(self, size):
        self.size = size
        self.buffer = [None] * size
        self.head = 0
        self.tail = 0
        self.count = 0

    def write(self, value):
        """Write value to buffer - BUG: off-by-one allows overwriting unread data."""
        if self.count >= self.size:
            raise BufferError("Buffer full")
        self.buffer[self.tail] = value
        self.tail = (self.tail + 1) % self.size
        self.count += 1

    def read(self):
        """Read value from buffer - BUG: can read uninitialized slot."""
        if self.count <= 0:
            raise BufferError("Buffer empty")
        value = self.buffer[self.head]
        self.head = (self.head + 1) % self.size
        self.count -= 1
        return value

    def is_full(self):
        """Check if buffer is full - BUG: incorrect boundary condition."""
        return self.count >= self.size  # Should be == self.size
