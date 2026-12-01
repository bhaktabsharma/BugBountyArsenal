"""
url_processor/stream.py – Memory-efficient streaming URL file reader.

Supports:
  - Files with millions of URLs
  - Streaming line-by-line (never loads full file into RAM)
  - Chunk-based processing with bounded memory
  - Progress tracking and checkpoint recovery
  - Mixed formats: plain URLs, scope files, raw HTTP requests
  - Automatic deduplication via bloom-filter-style hashing

Memory usage is O(chunk_size), not O(file_size).
"""
import os
import hashlib
import asyncio
import logging
from typing import AsyncIterator, Optional
from urllib.parse import urlparse

from url_processor.normalizer import normalize_url
from url_processor.deduplicator import URLDeduplicator

logger = logging.getLogger(__name__)

CHUNK_SIZE = 500          # URLs per processing chunk
MAX_QUEUE_SIZE = 2000     # Bounded queue — backpressure when workers are slow


class StreamingURLProcessor:
    """
    Reads a URL file lazily and feeds normalized, deduplicated URLs
    into an async queue for processing by scan workers.

    The file is never fully loaded into memory.
    """

    def __init__(
        self,
        url_file: str,
        deduplicator: Optional["URLDeduplicator"] = None,
        checkpoint_file: Optional[str] = None,
        skip_comments: bool = True,
        skip_blank: bool = True,
    ):
        self.url_file = url_file
        self.dedup = deduplicator or URLDeduplicator()
        self.checkpoint_file = checkpoint_file
        self.skip_comments = skip_comments
        self.skip_blank = skip_blank

        # Stats
        self.lines_read = 0
        self.urls_emitted = 0
        self.urls_skipped_dupe = 0
        self.urls_skipped_invalid = 0

        # Checkpoint (last processed line number for resume)
        self._resume_from_line = self._load_checkpoint()

    def _load_checkpoint(self) -> int:
        """Load the last processed line number from checkpoint file."""
        if not self.checkpoint_file:
            return 0
        try:
            with open(self.checkpoint_file, "r") as f:
                line_no = int(f.read().strip())
                logger.info(f"Checkpoint found: resuming from line {line_no}")
                return line_no
        except (FileNotFoundError, ValueError):
            return 0

    def _save_checkpoint(self, line_no: int) -> None:
        """Save current line number to checkpoint file."""
        if not self.checkpoint_file:
            return
        try:
            with open(self.checkpoint_file, "w") as f:
                f.write(str(line_no))
        except OSError:
            pass

    def clear_checkpoint(self) -> None:
        """Remove checkpoint file on successful completion."""
        if self.checkpoint_file:
            try:
                os.remove(self.checkpoint_file)
            except OSError:
                pass

    def _is_valid_url(self, url: str) -> bool:
        """Quick check that the URL is parseable and has a host."""
        try:
            p = urlparse(url)
            return bool(p.scheme in ("http", "https") and p.netloc)
        except Exception:
            return False

    def _clean_line(self, line: str) -> Optional[str]:
        """Clean a raw line from the URL file."""
        line = line.strip()
        if not line:
            return None
        if self.skip_comments and line.startswith(("#", "//", ";")):
            return None
        # Auto-add scheme if missing
        if not line.startswith(("http://", "https://")):
            if line.startswith("//"):
                line = "http:" + line
            elif "://" not in line:
                line = "http://" + line
        return line

    async def stream_urls(self) -> AsyncIterator[dict]:
        """
        Async generator that yields normalized target dicts one at a time.
        Uses lazy file reading — memory stays bounded regardless of file size.
        """
        from request.parser import parse_target

        file_size = os.path.getsize(self.url_file)
        logger.info(
            f"Streaming {self.url_file} "
            f"({file_size/1024/1024:.1f} MB) "
            f"resuming from line {self._resume_from_line}"
        )

        with open(self.url_file, "r", encoding="utf-8", errors="replace") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                self.lines_read = line_no

                # Skip already-processed lines (resume mode)
                if line_no <= self._resume_from_line:
                    continue

                url_str = self._clean_line(raw_line)
                if not url_str:
                    continue

                if not self._is_valid_url(url_str):
                    self.urls_skipped_invalid += 1
                    continue

                # Normalize and deduplicate
                normalized = normalize_url(url_str)
                if not normalized:
                    self.urls_skipped_invalid += 1
                    continue

                if self.dedup.is_duplicate(normalized):
                    self.urls_skipped_dupe += 1
                    continue

                self.dedup.add(normalized)

                try:
                    target = parse_target(normalized)
                    target["_source_line"] = line_no
                    target["_raw_url"] = url_str
                except Exception:
                    self.urls_skipped_invalid += 1
                    continue

                self.urls_emitted += 1

                # Checkpoint every 10,000 URLs
                if self.urls_emitted % 10_000 == 0:
                    self._save_checkpoint(line_no)
                    logger.info(
                        f"Progress: {self.urls_emitted:,} URLs emitted "
                        f"| {self.urls_skipped_dupe:,} dupes | "
                        f"line {line_no:,}/{self.lines_read:,}"
                    )

                yield target

                # Yield control every batch to avoid blocking event loop
                if self.urls_emitted % 100 == 0:
                    await asyncio.sleep(0)

        logger.info(
            f"Stream complete: {self.urls_emitted:,} unique URLs | "
            f"{self.urls_skipped_dupe:,} dupes | "
            f"{self.urls_skipped_invalid:,} invalid"
        )

    def stats(self) -> dict:
        return {
            "lines_read": self.lines_read,
            "urls_emitted": self.urls_emitted,
            "urls_skipped_duplicate": self.urls_skipped_dupe,
            "urls_skipped_invalid": self.urls_skipped_invalid,
        }


async def stream_url_file_to_queue(
    url_file: str,
    queue: asyncio.Queue,
    deduplicator: "URLDeduplicator",
    checkpoint_file: Optional[str] = None,
) -> dict:
    """
    Stream a URL file into a bounded async queue.
    Applies backpressure when the queue is full (workers are falling behind).
    Returns streaming statistics.
    """
    processor = StreamingURLProcessor(
        url_file=url_file,
        deduplicator=deduplicator,
        checkpoint_file=checkpoint_file,
    )
    async for target in processor.stream_urls():
        # Block here if queue is full — backpressure prevents memory blowup
        await queue.put(target)
    return processor.stats()
