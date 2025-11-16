// mem_monitor_common.h
#ifndef MEM_MONITOR_COMMON_H
#define MEM_MONITOR_COMMON_H

#ifndef __VMLINUX_H__
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
#endif

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

// 이벤트 종류 (훅포인트 기반 명명)
enum event_type {
    EVT_HANDLE_MM_FAULT,
    EVT_MM_VMSCAN_LRU_SHRINK_INACTIVE,
    EVT_MM_PAGE_ALLOC,
    EVT_BLOCK_IO,
    EVT_FILE_FAULT,
    EVT_HANDLE_MM_FAULT_RET,
    EVT_VFS_IO,
    EVT_PTE_SET,
    EVT_FILEMAP_ADD,
    EVT_FILEMAP_DEL,
    EVT_SWAP_IN,
    EVT_THP_COLLAPSE,
    EVT_THP_SPLIT,
};

struct event_hdr {
    __u64 ts_ns;
    __u64 start_time_ns;
    __u32 tgid;
    __u32 pid;
    __u16 type;     //enum event type
    __u32 size;     
    __u32 cpu;
    __u32 flags;
    char comm[TASK_COMM_LEN];
};

struct ev_handle_mm_fault { unsigned long address; unsigned int flags; };
struct ev_mm_vmscan_lru_shrink_inactive  { int nr_scanned; int nr_reclaimed; };
struct ev_mm_page_alloc { unsigned long pfn; unsigned int order; };

// Block IO (tracepoint: block:block_rq_issue) - small payload
struct ev_block_io {
    __u32 dev;        // encoded dev_t (major/minor packed)
    __u32 rwflag;     // 0: read, 1: write, others: unknown
    __u64 sector;     // starting LBA (512-byte sectors)
    __u32 nr_sector;  // number of sectors
    __u8  seq;        // 1: sequential, 0: random/unknown
    __u8  _pad[3];
};

struct ev_file_fault { // file-backed fault (entry)
    __u32 dev;        // encoded dev_t (major/minor packed)
    __u64 ino;        // inode number
    __u64 pgoff;      // page offset (PAGE_SIZE units)
    __u8  seq;        // 1: sequential, 0: random/unknown
    __u8  _pad[3];
};

struct ev_fault_ret { // handle_mm_fault return (kretprobe)
    __u32 dev;        // file mapping dev (0 if anon)
    __u64 ino;        // inode (0 if anon)
    __u64 pgoff;      // page offset (0 if anon)
    __u64 address;    // fault VA
    __u32 ret;        // vm_fault_t raw bits (kernel-dependent)
    __u32 _pad;
};

struct ev_vfs_io { // vfs read/write pos/len (syscall-layer)
    __u32 dev;        // encoded dev_t
    __u64 ino;        // inode number
    __u64 pos;        // file offset in bytes (before IO)
    __u32 len;        // requested count in bytes
    __u8  rw;         // 0=read, 1=write
    __u8  seq;        // pos == last_end ? 1 : 0
    __u8  _pad[2];
};

// PTE set observation (kretprobe/finish_fault)
struct ev_pte_set {
    unsigned long address;  // VA that got mapped
    unsigned long pfn;      // PFN extracted from PTE
    unsigned long paddr;    // physical address (pfn<<PAGE_SHIFT | va_off)
    unsigned long pte_val;  // raw PTE value (arch-dependent)
};

// File page cache changes
struct ev_filemap_add {
    __u32 dev;     // encoded dev_t
    __u64 ino;     // inode number
    __u64 index;   // page index (PAGE_SIZE units)
};

struct ev_filemap_del {
    __u32 dev;     // encoded dev_t
    __u64 ino;     // inode number
    __u64 index;   // page index (PAGE_SIZE units)
};

// Swap-in via do_swap_page (address only, details kernel-dependent)
struct ev_swap_in {
    unsigned long address;
};

// THP events (collapse/split). Order indicates page order (e.g., 9 for 2MB)
struct ev_thp {
    __u32 order;
    __u32 _pad;
};

struct event {
    struct event_hdr h;
    union {
        struct ev_handle_mm_fault handle_mm_fault;
        struct ev_mm_vmscan_lru_shrink_inactive  mm_vmscan_lru_shrink_inactive;
        struct ev_mm_page_alloc mm_page_alloc;
        struct ev_block_io block_io;
        struct ev_file_fault file_fault;
        struct ev_fault_ret fault_ret;
        struct ev_vfs_io vfs_io;
        struct ev_pte_set pte_set;
        struct ev_filemap_add filemap_add;
        struct ev_filemap_del filemap_del;
        struct ev_swap_in swap_in;
        struct ev_thp thp;
    } u;
};

// IO sequential-state key/value used by BPF-side maps
struct io_seq_key {
    __u32 tgid;
    __u32 dev;   // encoded dev_t (major/minor)
};

struct io_seq_state {
    __u64 last_sector;
    __u32 last_nr_sector;
};

// Per-file seq state: (tgid, dev, ino) -> last pgoff
struct file_seq_key {
    __u32 tgid;
    __u32 dev;
    __u64 ino;
};

struct file_seq_state {
    __u64 last_pgoff;
};

// VFS seq state: (tgid, dev, ino) -> last_end_pos(bytes)
struct vfs_seq_key {
    __u32 tgid;
    __u32 dev;
    __u64 ino;
};

struct vfs_seq_state {
    __u64 last_end_pos;
};

// Pending fault info for kretprobe correlation: key=pid (tid)
struct pending_fault_info {
    __u64 address;
    __u32 dev;
    __u64 ino;
    __u64 pgoff;
};

struct config {
    __u32 enable_types;        // 비트마스크: (1<<type)
    __u32 use_comm;            // 0/1
    char target_comm[TASK_COMM_LEN];
    __u32 _reserved;
};

#endif // MEM_MONITOR_COMMON_H


