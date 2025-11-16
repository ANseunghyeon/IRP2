// mem_monitor_maps.h (BPF-side only)
#ifndef MEM_MONITOR_MAPS_H
#define MEM_MONITOR_MAPS_H

// cfg: 런타임 설정
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} cfg SEC(".maps");

// targets: TGID -> start_time_ns
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} targets SEC(".maps");

// dropcnt: 0=reserve 실패, 1=필터 드롭
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} dropcnt SEC(".maps");

// IO seq-state: (tgid, dev) -> last sector + last len
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct io_seq_key);
    __type(value, struct io_seq_state);
} io_seq SEC(".maps");

// per-file seq map: (tgid, dev, ino) -> last pgoff
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct file_seq_key);
    __type(value, struct file_seq_state);
} file_seq SEC(".maps");

// VFS seq-state: (tgid, dev, ino) -> last_end_pos
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct vfs_seq_key);
    __type(value, struct vfs_seq_state);
} vfs_seq SEC(".maps");

// Pending faults by TID for kretprobe correlation
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32); // pid (tid)
    __type(value, struct pending_fault_info);
} pfaults SEC(".maps");

// Correlate finish_fault entry/return: tid -> vmf ptr (u64)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u64);
} vmf_args SEC(".maps");

// 링버퍼
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} rb SEC(".maps");

#endif // MEM_MONITOR_MAPS_H


