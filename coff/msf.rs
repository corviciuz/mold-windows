//! Multi-Stream File (MSF v7 / PDB container) reader and parallel writer.

use std::path::Path;

use mold_common::endian::write_ul32;
use mold_common::output_file::OutputFile;
use mold_common::parallel::rayon::prelude::*;

pub const BLOCK_SIZE: usize = 4096;
const BITS_PER_FPM_BLOCK: usize = BLOCK_SIZE * 8; // 32768
const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
pub const NIL_STREAM_SIZE: u32 = u32::MAX;

#[inline]
pub fn blocks_for(bytes: usize) -> usize {
    bytes.div_ceil(BLOCK_SIZE)
}

#[inline]
fn is_fpm_block(block: usize) -> bool {
    let rem = block % BLOCK_SIZE;
    rem == 1 || rem == 2
}

struct BlockAlloc {
    cursor: usize,
}

impl BlockAlloc {
    fn new() -> Self {
        Self { cursor: 3 } // 0 = SuperBlock, 1 = FPM1, 2 = FPM2
    }

    fn alloc(&mut self, count: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            if is_fpm_block(self.cursor) {
                self.cursor += 1;
                continue;
            }
            out.push(self.cursor as u32);
            self.cursor += 1;
        }
        out
    }
}

/// Writes `streams` into `out_path` using MSF v7 format with parallel page copies.
/// Use `None` to represent a nil stream (`0xFFFFFFFF` size), `Some(&[])` for a 0-byte stream.
pub fn write_msf(out_path: &Path, streams: &[Option<&[u8]>]) {
    let mut alloc = BlockAlloc::new();

    let mut dir_bytes_len = 4 + streams.len() * 4;
    let mut stream_blocks: Vec<Vec<u32>> = Vec::with_capacity(streams.len());
    for s in streams {
        let bcount = match s {
            Some(bytes) => blocks_for(bytes.len()),
            None => 0,
        };
        dir_bytes_len += bcount * 4;
        stream_blocks.push(alloc.alloc(bcount));
    }

    let num_dir_blocks = blocks_for(dir_bytes_len);
    let dir_blocks = alloc.alloc(num_dir_blocks);
    let block_map_addr = alloc.alloc(1)[0];
    let num_blocks = alloc.cursor;

    let mut dir_buf = Vec::with_capacity(num_dir_blocks * BLOCK_SIZE);
    dir_buf.extend_from_slice(&(streams.len() as u32).to_le_bytes());
    for s in streams {
        let sz = match s {
            Some(bytes) => bytes.len() as u32,
            None => NIL_STREAM_SIZE,
        };
        dir_buf.extend_from_slice(&sz.to_le_bytes());
    }
    for blocks in &stream_blocks {
        for &b in blocks {
            dir_buf.extend_from_slice(&b.to_le_bytes());
        }
    }
    dir_buf.resize(num_dir_blocks * BLOCK_SIZE, 0);

    let total_size = (num_blocks * BLOCK_SIZE) as u64;
    let mut out = OutputFile::open(out_path, total_size, 0o644, false, true);
    let buf = out.buf();
    let hdr_len = BLOCK_SIZE.min(buf.len());
    buf[..hdr_len].fill(0);

    // SuperBlock at block 0.
    buf[..32].copy_from_slice(MSF_MAGIC);
    write_ul32(&mut buf[32..36], BLOCK_SIZE as u32);
    write_ul32(&mut buf[36..40], 1); // Active FPM block = 1
    write_ul32(&mut buf[40..44], num_blocks as u32);
    write_ul32(&mut buf[44..48], dir_bytes_len as u32);
    write_ul32(&mut buf[48..52], 0);
    write_ul32(&mut buf[52..56], block_map_addr);

    // Initialize unused reserved FPM blocks (every BLOCK_SIZE interval) to 0xFF (free).
    for phys_start in (BLOCK_SIZE..num_blocks).step_by(BLOCK_SIZE) {
        for slot in [1usize, 2usize] {
            let off = (phys_start + slot) * BLOCK_SIZE;
            if off + BLOCK_SIZE <= buf.len() {
                buf[off..off + BLOCK_SIZE].fill(0xFF);
            }
        }
    }

    // Populate FPM1/FPM2: bits 0..num_blocks are allocated (0), trailing bits free (1).
    // In MSF v7, FPM interval `k` covers `BITS_PER_FPM_BLOCK` blocks and resides at
    // physical block `k * BLOCK_SIZE + 1` (FPM1) and `+ 2` (FPM2).
    let num_intervals = num_blocks.div_ceil(BITS_PER_FPM_BLOCK);
    for k in 0..num_intervals {
        let bit_start = k * BITS_PER_FPM_BLOCK;
        let phys_start = k * BLOCK_SIZE;
        let fpm1_off = (phys_start + 1) * BLOCK_SIZE;
        let fpm2_off = (phys_start + 2) * BLOCK_SIZE;
        if fpm1_off + BLOCK_SIZE <= buf.len() {
            buf[fpm1_off..fpm1_off + BLOCK_SIZE].fill(0xFF);
            let limit = (num_blocks - bit_start).min(BITS_PER_FPM_BLOCK);
            let full_bytes = limit / 8;
            buf[fpm1_off..fpm1_off + full_bytes].fill(0);
            if limit % 8 != 0 {
                buf[fpm1_off + full_bytes] = 0xFFu8 << (limit % 8);
            }
        }
        if fpm2_off + BLOCK_SIZE <= buf.len() {
            buf[fpm2_off..fpm2_off + BLOCK_SIZE].fill(0xFF);
        }
    }

    // Write Directory block map.
    let map_off = (block_map_addr as usize) * BLOCK_SIZE;
    buf[map_off..map_off + BLOCK_SIZE].fill(0);
    for (i, &db) in dir_blocks.iter().enumerate() {
        write_ul32(&mut buf[map_off + i * 4..map_off + i * 4 + 4], db);
    }

    // Write Directory blocks.
    for (i, &db) in dir_blocks.iter().enumerate() {
        let dst = (db as usize) * BLOCK_SIZE;
        let src = i * BLOCK_SIZE;
        buf[dst..dst + BLOCK_SIZE].copy_from_slice(&dir_buf[src..src + BLOCK_SIZE]);
    }

    // Copy all stream payloads in parallel by pre-allocated disjoint blocks.
    let base_addr = buf.as_mut_ptr() as usize;
    let buf_len = buf.len();
    stream_blocks
        .par_iter()
        .zip(streams.par_iter())
        .for_each(|(blocks, stream_opt)| {
            let Some(data) = stream_opt else {
                return;
            };
            let copy_chunk = |chunk_idx_start: usize, chunk: &[u32]| {
                let ptr = base_addr as *mut u8;
                for (i, &blk) in chunk.iter().enumerate() {
                    let src_off = (chunk_idx_start + i) * BLOCK_SIZE;
                    let copy_len = (data.len() - src_off).min(BLOCK_SIZE);
                    let dst_off = (blk as usize) * BLOCK_SIZE;
                    debug_assert!(dst_off + copy_len <= buf_len);
                    // SAFETY: `BlockAlloc` hands out strictly unique block indices per stream chunk.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            data.as_ptr().add(src_off),
                            ptr.add(dst_off),
                            copy_len,
                        );
                    }
                }
            };
            // Sub-split large streams (e.g. TPI/IPI/DBI) across workers so single-stream copy saturates RAM bandwidth.
            if blocks.len() > 256 {
                const CHUNK: usize = 64;
                blocks.par_chunks(CHUNK).enumerate().for_each(|(ci, chunk)| {
                    copy_chunk(ci * CHUNK, chunk);
                });
            } else {
                copy_chunk(0, blocks);
            }
        });

    out.close();
}

/// Minimal read-only MSF v7 reader (used for reading external `/Zi` Type Server `.pdb` files).
pub struct MsfFile<'a> {
    data: &'a [u8],
    block_size: usize,
    stream_sizes: Vec<u32>,
    stream_blocks: Vec<Vec<u32>>,
}

impl<'a> MsfFile<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 56 || &data[..32] != MSF_MAGIC {
            return Err("invalid MSF 7.00 magic header".to_owned());
        }
        let read_u32 = |off: usize| -> u32 {
            u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
        };
        let block_size = read_u32(32) as usize;
        if !block_size.is_power_of_two() || block_size < 512 {
            return Err(format!("invalid MSF block size {block_size}"));
        }
        let num_blocks = read_u32(40) as usize;
        let dir_bytes_len = read_u32(44) as usize;
        let block_map_addr = read_u32(52) as usize;

        let total_bytes = num_blocks
            .checked_mul(block_size)
            .ok_or_else(|| "MSF block count overflow".to_owned())?;
        if data.len() < total_bytes {
            return Err("truncated MSF file".to_owned());
        }
        if dir_bytes_len > data.len() {
            return Err("MSF directory exceeds file size".to_owned());
        }

        let num_dir_blocks = dir_bytes_len.div_ceil(block_size);
        let map_off = block_map_addr
            .checked_mul(block_size)
            .ok_or_else(|| "MSF block map offset overflow".to_owned())?;
        let map_bytes = num_dir_blocks
            .checked_mul(4)
            .and_then(|n| map_off.checked_add(n))
            .ok_or_else(|| "MSF directory block map overflow".to_owned())?;
        if map_bytes > data.len() {
            return Err("truncated MSF directory block map".to_owned());
        }

        let mut dir_bytes = Vec::with_capacity(num_dir_blocks * block_size);
        for i in 0..num_dir_blocks {
            let blk = read_u32(map_off + i * 4) as usize;
            let off = blk
                .checked_mul(block_size)
                .ok_or_else(|| "MSF directory block offset overflow".to_owned())?;
            let end = off
                .checked_add(block_size)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| "invalid MSF directory block index".to_owned())?;
            dir_bytes.extend_from_slice(&data[off..end]);
        }
        dir_bytes.truncate(dir_bytes_len);

        if dir_bytes.len() < 4 {
            return Err("truncated MSF stream directory".to_owned());
        }
        let d_u32 = |off: usize| -> Option<u32> {
            dir_bytes.get(off..off + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        };
        let num_streams = d_u32(0).unwrap() as usize;
        let mut cursor = 4usize;
        let sizes_end = num_streams
            .checked_mul(4)
            .and_then(|n| cursor.checked_add(n))
            .ok_or_else(|| "truncated stream sizes".to_owned())?;
        if sizes_end > dir_bytes.len() {
            return Err("truncated stream sizes".to_owned());
        }
        let mut stream_sizes = Vec::with_capacity(num_streams);
        for _ in 0..num_streams {
            stream_sizes.push(d_u32(cursor).unwrap());
            cursor += 4;
        }
        let mut stream_blocks = Vec::with_capacity(num_streams);
        for &sz in &stream_sizes {
            if sz == NIL_STREAM_SIZE {
                stream_blocks.push(Vec::new());
                continue;
            }
            let nb = (sz as usize).div_ceil(block_size);
            let blocks_end = nb
                .checked_mul(4)
                .and_then(|n| cursor.checked_add(n))
                .ok_or_else(|| "truncated stream blocks".to_owned())?;
            if blocks_end > dir_bytes.len() {
                return Err("truncated stream blocks".to_owned());
            }
            let mut blks = Vec::with_capacity(nb);
            for _ in 0..nb {
                blks.push(d_u32(cursor).unwrap());
                cursor += 4;
            }
            stream_blocks.push(blks);
        }

        Ok(Self { data, block_size, stream_sizes, stream_blocks })
    }

    pub fn num_streams(&self) -> usize {
        self.stream_sizes.len()
    }

    pub fn read_stream(&self, idx: usize) -> Option<Vec<u8>> {
        let sz = *self.stream_sizes.get(idx)?;
        if sz == NIL_STREAM_SIZE {
            return None;
        }
        let sz = sz as usize;
        if sz > self.data.len() {
            return None;
        }
        let mut out = Vec::with_capacity(sz);
        for &blk in &self.stream_blocks[idx] {
            let off = (blk as usize).checked_mul(self.block_size)?;
            let take = (sz - out.len()).min(self.block_size);
            let end = off.checked_add(take).filter(|&e| e <= self.data.len())?;
            out.extend_from_slice(&self.data[off..end]);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_msf_streams() {
        let dir = std::env::temp_dir().join(format!("mold-msf-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.pdb");

        let s1: Vec<u8> = (0..10_000).map(|i| (i * 31) as u8).collect();
        let s2 = b"hello-msf".to_vec();
        write_msf(&path, &[Some(&[]), Some(&s1), None, Some(&s2)]);

        let raw = std::fs::read(&path).unwrap();
        let parsed = MsfFile::parse(&raw).unwrap();
        assert_eq!(parsed.num_streams(), 4);
        assert_eq!(parsed.read_stream(0).unwrap(), b"");
        assert_eq!(parsed.read_stream(1).unwrap(), s1);
        assert!(parsed.read_stream(2).is_none());
        assert_eq!(parsed.read_stream(3).unwrap(), s2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserves_fpm_blocks_every_4096_blocks() {
        let mut alloc = BlockAlloc::new();
        let blocks = alloc.alloc(5000);
        assert!(!blocks.contains(&1));
        assert!(!blocks.contains(&2));
        assert!(!blocks.contains(&4097));
        assert!(!blocks.contains(&4098));
        assert!(blocks.contains(&4096));
        assert!(blocks.contains(&4099));

        let dir = std::env::temp_dir().join(format!("mold-msf-16m-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.pdb");
        let big = vec![0xA5u8; 4150 * BLOCK_SIZE];
        write_msf(&path, &[Some(&big)]);

        let raw = std::fs::read(&path).unwrap();
        let parsed = MsfFile::parse(&raw).unwrap();
        assert!(!parsed.stream_blocks[0].contains(&4097));
        assert!(!parsed.stream_blocks[0].contains(&4098));
        assert_eq!(parsed.read_stream(0).unwrap().len(), big.len());
        // Physical block 4097 must hold FPM free bits (0xFF), untouched by stream payload (0xA5).
        assert_eq!(&raw[4097 * BLOCK_SIZE..4097 * BLOCK_SIZE + 8], &[0xFF; 8]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_corrupt_msf_without_oom_or_panic() {
        let mut buf = vec![0u8; 5 * BLOCK_SIZE];
        buf[..32].copy_from_slice(MSF_MAGIC);
        write_ul32(&mut buf[32..36], BLOCK_SIZE as u32);
        write_ul32(&mut buf[36..40], 1);
        write_ul32(&mut buf[40..44], 5);
        write_ul32(&mut buf[44..48], 8);
        write_ul32(&mut buf[52..56], 3);
        write_ul32(&mut buf[3 * BLOCK_SIZE..3 * BLOCK_SIZE + 4], 4);
        // Bogus huge num_streams inside an 8-byte directory must return Err without OOM.
        write_ul32(&mut buf[4 * BLOCK_SIZE..4 * BLOCK_SIZE + 4], u32::MAX);
        assert!(MsfFile::parse(&buf).is_err());

        // Valid 1-stream directory pointing to out-of-range block must return None from read_stream.
        write_ul32(&mut buf[44..48], 12);
        write_ul32(&mut buf[4 * BLOCK_SIZE..4 * BLOCK_SIZE + 4], 1);
        write_ul32(&mut buf[4 * BLOCK_SIZE + 4..4 * BLOCK_SIZE + 8], 16);
        write_ul32(&mut buf[4 * BLOCK_SIZE + 8..4 * BLOCK_SIZE + 12], 999);
        let parsed = MsfFile::parse(&buf).unwrap();
        assert!(parsed.read_stream(0).is_none());
    }
}
