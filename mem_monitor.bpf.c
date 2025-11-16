// mem_monitor.bpf.c

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "mem_monitor_common.h"
#include "mem_monitor_maps.h"

static __always_inline void incr_drop(__u32 idx) {
    __u64 *v;
    v = bpf_map_lookup_elem(&dropcnt, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline __u64 get_start_time_ns(struct task_struct *task) {
    __u64 st = 0;
    st = BPF_CORE_READ(task, start_time);
    return st;
}

static __always_inline bool comm_matches(const char *target) {
    if (!target)
        return false;
    char c[TASK_COMM_LEN];
    if (bpf_get_current_comm(&c, sizeof(c)) < 0)
        return false;
    #pragma unroll
    for (int i = 0; i < TASK_COMM_LEN; i++) {
        if (c[i] != target[i])
            return false;
        if (c[i] == '\0')
            break;
    }
    return true;
}

static __always_inline bool is_enabled(__u32 type) {
    __u32 k = 0;
    struct config *c = bpf_map_lookup_elem(&cfg, &k);
    if (!c)
        return true;
    return (c->enable_types & (1u << type)) != 0;
}

static __always_inline bool is_target_process(__u32 tgid, __u64 *out_start) {
    __u32 k = 0;
    struct config *c = bpf_map_lookup_elem(&cfg, &k);
    __u64 *st_v = bpf_map_lookup_elem(&targets, &tgid);

    if (st_v) {
        if (*st_v == 0) {
            struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
            __u64 st = get_start_time_ns(task);
            if (out_start)
                *out_start = st;
            bpf_map_update_elem(&targets, &tgid, &st, BPF_ANY);
            return true;
        }
        if (out_start)
            *out_start = *st_v;
        return true;
    }

    if (c && c->use_comm) {
        if (comm_matches(c->target_comm)) {
            struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
            __u64 st = get_start_time_ns(task);
            if (out_start)
                *out_start = st;
            bpf_map_update_elem(&targets, &tgid, &st, BPF_ANY);
            return true;
        }
    }

    return false;
}

static __always_inline void fill_header(struct event *e, __u16 type, __u64 st, __u32 tgid, __u32 pid) {
    e->h.ts_ns = bpf_ktime_get_ns();
    e->h.start_time_ns = st;
    e->h.tgid = tgid;
    e->h.pid = pid;
    e->h.type = type;
    e->h.size = sizeof(*e);
    e->h.cpu = bpf_get_smp_processor_id();
    e->h.flags = 0;
    bpf_get_current_comm(&e->h.comm, sizeof(e->h.comm));
}

char LICENSE[] SEC("license") = "GPL";

#if 0
// Block IO issue tracepoint (disabled on kernels without tracepoint BTF)
SEC("tp/block/block_rq_issue")
int tp_block_rq_issue(void *ctx) { return 0; }
#endif

SEC("kprobe/handle_mm_fault")
int BPF_KPROBE(kprobe_handle_mm_fault) {
    bool want_fault = is_enabled(EVT_HANDLE_MM_FAULT);
    bool want_ffault = is_enabled(EVT_FILE_FAULT);
    bool want_ret   = is_enabled(EVT_HANDLE_MM_FAULT_RET);
    if (!want_fault && !want_ffault && !want_ret)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    struct vm_area_struct *vma = (struct vm_area_struct *)PT_REGS_PARM1(ctx);
    unsigned long address = (unsigned long)PT_REGS_PARM2(ctx);
    unsigned int flags = (unsigned int)PT_REGS_PARM3(ctx);

    if (want_fault) {
        struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
        if (e) {
            fill_header(e, EVT_HANDLE_MM_FAULT, st, tgid, pid);
            e->u.handle_mm_fault.address = address;
            e->u.handle_mm_fault.flags = flags;
            bpf_ringbuf_submit(e, 0);
        } else {
            incr_drop(0);
        }
    }

    if (want_ffault || want_ret) {
        // Default to anon values (zeros for dev/ino/pgoff), always store address for FRET
        __u32 sdev = 0; __u64 ino = 0; __u64 pgoff = 0;
        struct file *file = BPF_CORE_READ(vma, vm_file);
        if (file) {
            struct inode *inode = BPF_CORE_READ(file, f_inode);
            ino = BPF_CORE_READ(inode, i_ino);
            sdev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
            unsigned long vm_start = BPF_CORE_READ(vma, vm_start);
            unsigned long vm_pgoff = BPF_CORE_READ(vma, vm_pgoff);
            if (address >= vm_start)
                pgoff = ((address - vm_start) >> 12) + vm_pgoff; // assume PAGE_SHIFT=12

            if (want_ffault) {
                struct file_seq_key key = { .tgid = tgid, .dev = sdev, .ino = ino };
                struct file_seq_state *fsp = bpf_map_lookup_elem(&file_seq, &key);
                __u8 is_seq = 0;
                if (fsp) {
                    if (fsp->last_pgoff + 1 == pgoff)
                        is_seq = 1;
                    fsp->last_pgoff = pgoff;
                } else {
                    struct file_seq_state init = { .last_pgoff = pgoff };
                    bpf_map_update_elem(&file_seq, &key, &init, BPF_ANY);
                }

                struct event *e2 = bpf_ringbuf_reserve(&rb, sizeof(*e2), 0);
                if (e2) {
                    fill_header(e2, EVT_FILE_FAULT, st, tgid, pid);
                    e2->u.file_fault.dev = sdev;
                    e2->u.file_fault.ino = ino;
                    e2->u.file_fault.pgoff = pgoff;
                    e2->u.file_fault.seq = is_seq;
                    bpf_ringbuf_submit(e2, 0);
                } else {
                    incr_drop(0);
                }
            }
        }

        if (want_ret) {
            __u32 tid = (__u32)pid_tgid;
            struct pending_fault_info info = {0};
            info.address = address;
            info.dev = sdev; info.ino = ino; info.pgoff = pgoff;
            bpf_map_update_elem(&pfaults, &tid, &info, BPF_ANY);
        }
    }
    return 0;
}

// kretprobe: capture handle_mm_fault return flags (major/minor)
SEC("kretprobe/handle_mm_fault")
int BPF_KRETPROBE(kret_handle_mm_fault, unsigned long ret) {
    if (!is_enabled(EVT_HANDLE_MM_FAULT_RET))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    __u32 tid = pid;
    struct pending_fault_info *p = bpf_map_lookup_elem(&pfaults, &tid);
    __u32 dev = 0; __u64 ino = 0; __u64 pgoff = 0; __u64 addr = 0;
    if (p) { dev = p->dev; ino = p->ino; pgoff = p->pgoff; addr = p->address; bpf_map_delete_elem(&pfaults, &tid); }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_HANDLE_MM_FAULT_RET, st, tgid, pid);
    e->u.fault_ret.dev = dev;
    e->u.fault_ret.ino = ino;
    e->u.fault_ret.pgoff = pgoff;
    e->u.fault_ret.address = addr;
    e->u.fault_ret.ret = (unsigned int)ret;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// Correlate and capture PTE value after finish_fault succeeds.
// We use entry to stash vmf*, and kretprobe to read pte and compute PFN/PADDR.
SEC("kprobe/finish_fault")
int BPF_KPROBE(kp_finish_fault, struct vm_fault *vmf) {
    if (!is_enabled(EVT_PTE_SET))
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }
    __u32 tid = (__u32)pid_tgid;
    __u64 vmf_ptr = (unsigned long)vmf;
    bpf_map_update_elem(&vmf_args, &tid, &vmf_ptr, BPF_ANY);
    return 0;
}

SEC("kretprobe/finish_fault")
int BPF_KRETPROBE(krp_finish_fault, unsigned long ret) {
    if (!is_enabled(EVT_PTE_SET))
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    __u32 tid = pid;
    __u64 *vmf_ptrp = bpf_map_lookup_elem(&vmf_args, &tid);
    if (!vmf_ptrp) return 0;
    struct vm_fault *vmf = (struct vm_fault *)(unsigned long)(*vmf_ptrp);
    bpf_map_delete_elem(&vmf_args, &tid);

    // Only report on success (ret == 0)
    if (ret != 0)
        return 0;

    unsigned long address = 0;
    bpf_core_read(&address, sizeof(address), &vmf->address);

    // pte pointer
    pte_t *ptep = NULL;
    bpf_core_read(&ptep, sizeof(ptep), &vmf->pte);
    if (!ptep) return 0;

    // Read raw PTE value as 64-bit (x86_64 assumption)
    unsigned long long pte_val = 0;
    bpf_probe_read_kernel(&pte_val, sizeof(pte_val), ptep);

    // Present bit check
    if ((pte_val & 0x1ULL) == 0)
        return 0;

    // Extract PFN from PTE (x86_64: bits 51:12)
    unsigned long long pfn = (pte_val & 0x000FFFFFFFFFF000ULL) >> 12;
    unsigned long long paddr = (pfn << 12) | (address & 0xFFFULL);

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_PTE_SET, st, tgid, pid);
    e->u.pte_set.address = address;
    e->u.pte_set.pfn = (unsigned long)pfn;
    e->u.pte_set.paddr = (unsigned long)paddr;
    e->u.pte_set.pte_val = (unsigned long)pte_val;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// VFS IO: read/write pos/len (best-effort across kernels)
SEC("kprobe/vfs_read")
int BPF_KPROBE(kp_vfs_read) {
    if (!is_enabled(EVT_VFS_IO)) return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32; __u32 pid = (__u32)pid_tgid; __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    if (!file) return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u32 dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
    __u64 fpos = 0; {
        loff_t *posp = (loff_t *)PT_REGS_PARM4(ctx);
        bpf_probe_read_kernel(&fpos, sizeof(fpos), posp);
    }
    __u64 count = (unsigned long)PT_REGS_PARM3(ctx);

    struct vfs_seq_key key = { .tgid = tgid, .dev = dev, .ino = ino };
    struct vfs_seq_state *vs = bpf_map_lookup_elem(&vfs_seq, &key);
    __u8 is_seq = 0;
    if (vs) {
        if (vs->last_end_pos == fpos) is_seq = 1;
        vs->last_end_pos = fpos + count;
    } else {
        struct vfs_seq_state init = { .last_end_pos = fpos + count };
        bpf_map_update_elem(&vfs_seq, &key, &init, BPF_ANY);
    }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_VFS_IO, st, tgid, pid);
    e->u.vfs_io.dev = dev; e->u.vfs_io.ino = ino; e->u.vfs_io.pos = fpos; e->u.vfs_io.len = (unsigned int)count; e->u.vfs_io.rw = 0; e->u.vfs_io.seq = is_seq;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/vfs_write")
int BPF_KPROBE(kp_vfs_write) {
    if (!is_enabled(EVT_VFS_IO)) return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32; __u32 pid = (__u32)pid_tgid; __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    if (!file) return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u32 dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
    __u64 fpos = 0; {
        loff_t *posp = (loff_t *)PT_REGS_PARM4(ctx);
        bpf_probe_read_kernel(&fpos, sizeof(fpos), posp);
    }
    __u64 count = (unsigned long)PT_REGS_PARM3(ctx);

    struct vfs_seq_key key = { .tgid = tgid, .dev = dev, .ino = ino };
    struct vfs_seq_state *vs = bpf_map_lookup_elem(&vfs_seq, &key);
    __u8 is_seq = 0;
    if (vs) {
        if (vs->last_end_pos == fpos) is_seq = 1;
        vs->last_end_pos = fpos + count;
    } else {
        struct vfs_seq_state init = { .last_end_pos = fpos + count };
        bpf_map_update_elem(&vfs_seq, &key, &init, BPF_ANY);
    }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_VFS_IO, st, tgid, pid);
    e->u.vfs_io.dev = dev; e->u.vfs_io.ino = ino; e->u.vfs_io.pos = fpos; e->u.vfs_io.len = (unsigned int)count; e->u.vfs_io.rw = 1; e->u.vfs_io.seq = is_seq;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/vmscan/mm_vmscan_lru_shrink_inactive")
int tp_mm_vmscan_lru_shrink_inactive(struct trace_event_raw_mm_vmscan_lru_shrink_inactive *ctx) {
    if (!is_enabled(EVT_MM_VMSCAN_LRU_SHRINK_INACTIVE))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }

    fill_header(e, EVT_MM_VMSCAN_LRU_SHRINK_INACTIVE, st, tgid, pid);
    e->u.mm_vmscan_lru_shrink_inactive.nr_scanned = ctx->nr_scanned;
    e->u.mm_vmscan_lru_shrink_inactive.nr_reclaimed = ctx->nr_reclaimed;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/kmem/mm_page_alloc")
int tp_mm_page_alloc(struct trace_event_raw_mm_page_alloc *ctx) {
    if (!is_enabled(EVT_MM_PAGE_ALLOC))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }

    fill_header(e, EVT_MM_PAGE_ALLOC, st, tgid, pid);
    e->u.mm_page_alloc.pfn = ctx->pfn;
    e->u.mm_page_alloc.order = ctx->order;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int tp_sched_process_exit(struct trace_event_raw_sched_process_template *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    bpf_map_delete_elem(&targets, &tgid);
    return 0;
}

SEC("tp/sched/sched_process_exec")
int tp_sched_process_exec(void *ctx) {
    __u32 k = 0;
    struct config *c = bpf_map_lookup_elem(&cfg, &k);
    if (!c || !c->use_comm)
        return 0;

    if (!comm_matches(c->target_comm))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    __u64 st = get_start_time_ns(task);
    bpf_map_update_elem(&targets, &tgid, &st, BPF_ANY);
    return 0;
}

// ---------------------- File page cache add/delete (tp_btf) ----------------------
SEC("tp_btf/filemap_add_to_page_cache")
int BPF_PROG(tp_filemap_add_to_page_cache, struct address_space *mapping, struct page *page, unsigned long index) {
    if (!is_enabled(EVT_FILEMAP_ADD))
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    struct inode *inode = BPF_CORE_READ(mapping, host);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u32 dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_FILEMAP_ADD, st, tgid, pid);
    e->u.filemap_add.dev = dev;
    e->u.filemap_add.ino = ino;
    e->u.filemap_add.index = index;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp_btf/filemap_delete_from_page_cache")
int BPF_PROG(tp_filemap_delete_from_page_cache, struct address_space *mapping, struct page *page, unsigned long index) {
    if (!is_enabled(EVT_FILEMAP_DEL))
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    struct inode *inode = BPF_CORE_READ(mapping, host);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u32 dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_FILEMAP_DEL, st, tgid, pid);
    e->u.filemap_del.dev = dev;
    e->u.filemap_del.ino = ino;
    e->u.filemap_del.index = index;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ---------------------- Swap-in (do_swap_page) ----------------------
SEC("kprobe/do_swap_page")
int BPF_KPROBE(kp_do_swap_page, struct vm_fault *vmf) {
    if (!is_enabled(EVT_SWAP_IN))
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    unsigned long address = 0;
    bpf_core_read(&address, sizeof(address), &vmf->address);

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_SWAP_IN, st, tgid, pid);
    e->u.swap_in.address = address;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ---------------------- THP events (fallback: no field reads) ----------------------
SEC("tp/mm/thp_collapse_alloc")
int tp_mm_thp_collapse_alloc(void *ctx) {
    if (!is_enabled(EVT_THP_COLLAPSE))
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_THP_COLLAPSE, st, tgid, pid);
    e->u.thp.order = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/mm/thp_split_huge_page")
int tp_mm_thp_split_huge_page(void *ctx) {
    if (!is_enabled(EVT_THP_SPLIT))
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 pid = (__u32)pid_tgid;
    __u64 st = 0;
    if (!is_target_process(tgid, &st)) { incr_drop(1); return 0; }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { incr_drop(0); return 0; }
    fill_header(e, EVT_THP_SPLIT, st, tgid, pid);
    e->u.thp.order = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}