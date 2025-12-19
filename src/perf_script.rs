use addr2line::Loader;
use anyhow::{Result, bail};
use linux_perf_data::linux_perf_event_reader::{
    EventRecord, Mmap2FileId, Mmap2Record, MmapRecord, SampleRecord,
};
use linux_perf_data::{PerfFileReader, PerfFileRecord};
use std::fmt::Write;
use std::io::Cursor;
use std::time::Instant;

use std::collections::{BTreeMap, HashMap, hash_map};

#[derive(Debug)]
struct MmapEntry {
    start: u64,
    end: u64,
    pgoff: u64,
    file_id: usize,
}

#[derive(Default)]
struct ProcMaps {
    maps: BTreeMap<u64, MmapEntry>, // keyed by start
}

struct ElfFile {
    loader: Loader,
    path: String,
}

#[derive(Default)]
struct State {
    proc_maps: HashMap<i32, ProcMaps>,
    file_paths: HashMap<String, usize>,
    files: Vec<ElfFile>,
    comms: HashMap<i32, String>,
}

impl State {
    fn resolve_addr(&self, pid: i32, ip: u64) -> Option<(&ElfFile, u64)> {
        let maps = self.proc_maps.get(&pid)?;
        let (_, entry) = maps.maps.range(..=ip).next_back()?;
        if ip >= entry.end {
            return None;
        }

        let dso_relative = ip - entry.start + entry.pgoff;
        Some((&self.files[entry.file_id], dso_relative))
    }

    fn lookup_file(&mut self, path: String, file_id: Option<Mmap2FileId>) -> Result<usize> {
        let new_id = self.files.len();
        Ok(match self.file_paths.entry(path) {
            hash_map::Entry::Occupied(occupied_entry) => *occupied_entry.get(),
            hash_map::Entry::Vacant(vacant_entry) => {
                let real_path =
                    if let Some(stripped) = vacant_entry.key().strip_suffix(" (deleted)") {
                        stripped
                    } else {
                        vacant_entry.key()
                    };
                let Ok(loader) = Loader::new(real_path) else {
                    bail!("Failed to load file {} {file_id:?}", vacant_entry.key());
                };
                let elf_file = ElfFile {
                    loader,
                    path: vacant_entry.key().clone(),
                };
                vacant_entry.insert(new_id);
                self.files.push(elf_file);
                new_id
            }
        })
    }

    fn add_mmap(
        &mut self,
        pid: i32,
        address: u64,
        length: u64,
        page_offset: u64,
        path: String,
        file_id: Option<Mmap2FileId>,
    ) -> Result<()> {
        let entry = MmapEntry {
            start: address,
            end: address + length,
            pgoff: page_offset,
            file_id: self.lookup_file(path.clone(), file_id)?,
        };

        let maps = self.proc_maps.entry(pid).or_default();

        // Remove overlapping mappings
        maps.maps
            .retain(|_, m| m.end <= entry.start || m.start >= entry.end);

        maps.maps.insert(entry.start, entry);
        Ok(())
    }
}

pub fn perf_script(data: &[u8]) -> Result<String, anyhow::Error> {
    let mut result = String::new();

    macro_rules! wln {
        ($($args:tt)*) => {
            writeln!(result, $($args)*).unwrap();
        };
    }

    let cursor = Cursor::new(data);
    let PerfFileReader {
        mut perf_file,
        mut record_iter,
    } = PerfFileReader::parse_file(cursor)?;
    let start_global = Instant::now();
    let mut batch_start = Instant::now();
    let mut count: u64 = 0;
    let batch_size: u64 = 500_000;
    let mut state = State::default();
    while let Some(record) = record_iter.next_record(&mut perf_file)? {
        // "Start by reading the perf events only"
        // In a real clone, you would access `record` here.
        // Example: if let PerfFileRecord::EventRecord { record, .. } = record { ... }

        match record {
            PerfFileRecord::EventRecord { attr_index, record } => {
                let attr = &perf_file.event_attributes()[attr_index];
                let parsed_record = record.parse().unwrap();
                match parsed_record {
                    EventRecord::Mmap(MmapRecord {
                        pid,
                        address,
                        length,
                        page_offset,
                        mut path,
                        ..
                    }) => {
                        let mut path_vec = vec![0u8; path.len()];
                        path.read_exact(&mut path_vec).unwrap();
                        let path_str = String::from_utf8_lossy(&path_vec).into_owned();
                        _ = state.add_mmap(pid, address, length, page_offset, path_str, None);
                    }
                    EventRecord::Mmap2(Mmap2Record {
                        pid,
                        address,
                        length,
                        page_offset,
                        mut path,
                        file_id,
                        ..
                    }) => {
                        let mut path_vec = vec![0u8; path.len()];
                        path.read_exact(&mut path_vec).unwrap();
                        let path_str = String::from_utf8_lossy(&path_vec).into_owned();
                        _ = state.add_mmap(
                            pid,
                            address,
                            length,
                            page_offset,
                            path_str,
                            Some(file_id),
                        );
                    }
                    EventRecord::Comm(mut comm) => {
                        let mut buf = vec![0u8; comm.name.len()];
                        comm.name.read_exact(&mut buf).unwrap();
                        let comm_str = String::from_utf8_lossy(&buf).into_owned();
                        state.comms.insert(comm.tid, comm_str);
                    }
                    EventRecord::Sample(SampleRecord {
                        id,
                        addr,
                        stream_id,
                        raw,
                        ip,
                        timestamp,
                        pid,
                        tid,
                        cpu,
                        period,
                        user_regs,
                        user_stack,
                        callchain,
                        phys_addr,
                        data_page_size,
                        code_page_size,
                        intr_regs,
                        cpu_mode,
                    }) => {
                        let timestamp = match timestamp {
                            Some(nano) => format!("{:.6}", nano as f64 / 1e9),
                            None => "".to_owned(),
                        };
                        let pid_tid = match (pid, tid) {
                            (Some(pid), Some(tid)) if pid == tid => format!("{pid}"),
                            (Some(pid), Some(tid)) => format!("{pid}/{tid}"),
                            (None, Some(id)) | (Some(id), None) => format!("{id}"),
                            (None, None) => "".to_owned(),
                        };
                        let tid = tid.unwrap_or_else(|| pid.unwrap_or_default());
                        let process_name =
                            state.comms.get(&tid).map(|x| x.as_str()).unwrap_or("comm");
                        let cpu = match cpu {
                            Some(cpu) => format!("[{cpu:0>3}]"),
                            None => "".to_owned(),
                        };
                        let period = period.unwrap_or(0);
                        wln!(
                            "{process_name} {pid_tid} {cpu} {timestamp}:\t{period:?} {}:",
                            attr.name.as_ref().unwrap()
                        );
                        if let Some(callchain) = callchain {
                            for i in 0..callchain.len() {
                                let virt_addr = callchain.get(i).unwrap();
                                if let Some(pid) = pid
                                    && let Some((elf, elf_addr)) =
                                        state.resolve_addr(pid, virt_addr)
                                {
                                    if let Ok(mut frames) = elf.loader.find_frames(elf_addr) {
                                        let mut printed_anything = false;
                                        while let Ok(Some(frame)) = frames.next() {
                                            printed_anything = true;
                                            wln!(
                                                "\t{virt_addr:x} {}+0x{:x} ({})",
                                                if let Some(func) = frame.function
                                                    && let Ok(func) = func.demangle()
                                                {
                                                    func.into_owned()
                                                } else {
                                                    "[unknown]".to_owned()
                                                },
                                                5,
                                                elf.path,
                                            );
                                        }
                                        if !printed_anything {
                                            if let Some(symbol) =
                                                elf.loader.find_symbol_info(elf_addr)
                                            {
                                                wln!(
                                                    "\t{virt_addr:x} {}+0x{:x} ({})",
                                                    symbol.name(),
                                                    elf_addr - symbol.address(),
                                                    elf.path
                                                );
                                            } else {
                                                wln!("\t{virt_addr:x} [unknown] ({})", elf.path);
                                            }
                                        }
                                    } else {
                                        wln!("\t{virt_addr:x} [unknown] ({})", elf.path);
                                    }
                                } else {
                                    wln!("\t{virt_addr:x}");
                                }
                            }
                        }
                        wln!();
                    }
                    _ => {}
                }
            }
            PerfFileRecord::UserRecord(_) => {}
        }

        count += 1;
    }
    Ok(result)
}
