// mem_monitor.c

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <time.h>
#include <pthread.h>
#include <zlib.h>
#include <fcntl.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "mem_monitor_common.h"
#include "mem_monitor.skel.h" 

typedef struct {
    struct event *buf;
    size_t cap;
    size_t head;
    size_t tail;
    size_t count;
    int closed;
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    unsigned long long drops;
} event_queue_t;

static int eq_init(event_queue_t *q, size_t cap) {
    q->buf = (struct event *)malloc(sizeof(struct event) * cap);
    if (!q->buf) return -1;
    q->cap = cap; q->head = q->tail = q->count = 0; q->closed = 0; q->drops = 0;
    pthread_mutex_init(&q->mu, NULL);
    pthread_cond_init(&q->not_empty, NULL);
    pthread_cond_init(&q->not_full, NULL);
    return 0;
}

static void eq_close(event_queue_t *q) {
    pthread_mutex_lock(&q->mu);
    q->closed = 1;
    pthread_cond_broadcast(&q->not_empty);
    pthread_cond_broadcast(&q->not_full);
    pthread_mutex_unlock(&q->mu);
}

static void eq_destroy(event_queue_t *q) {
    free(q->buf);
    pthread_mutex_destroy(&q->mu);
    pthread_cond_destroy(&q->not_empty);
    pthread_cond_destroy(&q->not_full);
}

static int eq_try_push(event_queue_t *q, const struct event *e) {
    int ret = 0;
    pthread_mutex_lock(&q->mu);
    if (q->count == q->cap) {
        q->drops++;
        ret = -1;
    } else {
        q->buf[q->tail] = *e;
        q->tail = (q->tail + 1) % q->cap;
        q->count++;
        pthread_cond_signal(&q->not_empty);
    }
    pthread_mutex_unlock(&q->mu);
    return ret;
}

static int eq_pop_wait(event_queue_t *q, struct event *out, int timeout_ms) {
    int ret = 0;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (timeout_ms % 1000) * 1000000LL;
    if (ts.tv_nsec >= 1000000000LL) { ts.tv_sec++; ts.tv_nsec -= 1000000000LL; }

    pthread_mutex_lock(&q->mu);
    while (q->count == 0 && !q->closed) {
        if (pthread_cond_timedwait(&q->not_empty, &q->mu, &ts) == ETIMEDOUT) {
            pthread_mutex_unlock(&q->mu);
            return 1; // timeout
        }
    }
    if (q->count == 0 && q->closed) { ret = -1; }
    else {
        *out = q->buf[q->head];
        q->head = (q->head + 1) % q->cap;
        q->count--;
        pthread_cond_signal(&q->not_full);
        ret = 0;
    }
    pthread_mutex_unlock(&q->mu);
    return ret;
}

static volatile bool exiting = false;

static void sig_handler(int sig) {
    exiting = true;
}

struct poller_ctx {
    struct ring_buffer *rb;
    event_queue_t *queue;
};


static int handle_event(void *ctx, void *data, size_t data_sz) {
    struct poller_ctx *p = (struct poller_ctx *)ctx;
    struct event ev;
    size_t copy = data_sz < sizeof(ev) ? data_sz : sizeof(ev);
    memset(&ev, 0, sizeof(ev));
    memcpy(&ev, data, copy);
    (void)eq_try_push(p->queue, &ev);
    return 0;
}

struct agg_cfg {
    size_t batch_bytes;
    size_t batch_events;
    int flush_ms;
    int compress; // 0/1
    int verbose;  // 0/1
};

struct agg_ctx {
    event_queue_t *queue;
    struct mem_monitor_bpf *skel;
    struct agg_cfg cfg;
    struct {
        int enabled;           // 1 if writing to file
        FILE *fp;              // raw binary output
        gzFile gzfp;           // gzip output when compress=1
        char path[4096];
    } out;
};

static size_t zlib_compress_buf(const unsigned char *in, size_t in_len, unsigned char *out, size_t out_cap) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (deflateInit(&strm, 1) != Z_OK) return 0;
    strm.next_in = (Bytef *)in;
    strm.avail_in = (uInt)in_len;
    strm.next_out = out;
    strm.avail_out = (uInt)out_cap;
    int rc = deflate(&strm, Z_FINISH);
    if (rc != Z_STREAM_END) {
        deflateEnd(&strm);
        return 0;
    }
    deflateEnd(&strm);
    return (size_t)(out_cap - strm.avail_out);
}

static unsigned long long nsec_now() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

// -------------------- pagemap helpers (user-space PFN/paddr) --------------------
static int open_pagemap_fd_cached(unsigned int tgid, int *fd_cache, unsigned int *tgid_cache) {
    if (!fd_cache || !tgid_cache) return -1;
    if (*fd_cache >= 0 && *tgid_cache == tgid) return *fd_cache;
    if (*fd_cache >= 0) { close(*fd_cache); *fd_cache = -1; }
    char path[128];
    snprintf(path, sizeof(path), "/proc/%u/pagemap", tgid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { *fd_cache = fd; *tgid_cache = tgid; }
    return *fd_cache;
}

static int compute_page_shift(long page_size) {
    long ps = page_size > 0 ? page_size : 4096;
    int sh = 0;
    while (((long)1 << sh) < ps && sh < 31) sh++;
    return sh;
}

static int pagemap_get_pfn_cached(unsigned int tgid, unsigned long long va, unsigned long long *out_pfn,
                                  int *fd_cache, unsigned int *tgid_cache, long page_size) {
    if (!out_pfn || !fd_cache || !tgid_cache) return -1;
    int fd = open_pagemap_fd_cached(tgid, fd_cache, tgid_cache);
    if (fd < 0) return -1;
    unsigned long long vpn = va / (unsigned long long)page_size;
    off_t off = (off_t)(vpn * 8ULL);
    unsigned long long entry = 0;
    ssize_t r = pread(fd, &entry, sizeof(entry), off);
    if (r != (ssize_t)sizeof(entry)) return -1;
    // present bit (63) must be set
    if (((entry >> 63) & 1ULL) == 0ULL) return -2; // not present
    // PFN is typically low 55 bits
    unsigned long long pfn = entry & ((1ULL << 55) - 1ULL);
    *out_pfn = pfn;
    return 0;
}

static inline unsigned long long pfn_to_phys_with_va(unsigned long long pfn, unsigned long long va, int page_shift, long page_size) {
    return (pfn << page_shift) | (va & ((unsigned long long)page_size - 1ULL));
}

static void *aggregator_thread(void *arg) {
    struct agg_ctx *ac = (struct agg_ctx *)arg;
    const size_t max_raw = ac->cfg.batch_bytes;
    unsigned char *raw = (unsigned char *)malloc(max_raw);
    unsigned char *comp = (unsigned char *)malloc(max_raw + (max_raw / 8) + 64);
    if (!raw || !comp) {
        fprintf(stderr, "alloc failed for batch buffers\n");
        return NULL;
    }

    size_t raw_len = 0, ev_count = 0;
    unsigned long long last_flush = nsec_now();

    // pagemap state (lazy init, simple cache for last tgid)
    int pm_fd = -1; unsigned int pm_tgid = 0;
    long sys_page_size = sysconf(_SC_PAGESIZE);
    int sys_page_shift = compute_page_shift(sys_page_size);

    while (!exiting) {
        struct event ev;
        int rc = eq_pop_wait(ac->queue, &ev, 50);
        if (rc == -1) break; // closed
        unsigned long long now = nsec_now();

        if (rc == 0) {
            // optional verbose output
            if (ac->cfg.verbose) {
                switch (ev.h.type) {
                    case EVT_HANDLE_MM_FAULT:
                        printf("[FAULT] COMM:%-16s TGID:%-6u PID:%-6u ADDR:0x%lx FLAGS:%u\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid, ev.u.handle_mm_fault.address, ev.u.handle_mm_fault.flags);
                        break;
                    case EVT_MM_VMSCAN_LRU_SHRINK_INACTIVE:
                        printf("[SCAN ] COMM:%-16s TGID:%-6u PID:%-6u SCAN:%d RECL:%d\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid, ev.u.mm_vmscan_lru_shrink_inactive.nr_scanned, ev.u.mm_vmscan_lru_shrink_inactive.nr_reclaimed);
                        break;
                    case EVT_MM_PAGE_ALLOC:
                        printf("[ALLOC] COMM:%-16s TGID:%-6u PID:%-6u ORDER:%u PFN:%lu\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid, ev.u.mm_page_alloc.order, ev.u.mm_page_alloc.pfn);
                        break;
                    case EVT_BLOCK_IO:
                        printf("[IO   ] COMM:%-16s TGID:%-6u PID:%-6u DEV:0x%x LBA:%llu NS:%u SEQ:%u\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid,
                               ev.u.block_io.dev, (unsigned long long)ev.u.block_io.sector,
                               ev.u.block_io.nr_sector, ev.u.block_io.seq);
                        break;
                    case EVT_FILE_FAULT:
                        printf("[FFLT ] COMM:%-16s TGID:%-6u PID:%-6u DEV:0x%x INO:%llu PGOFF:%llu SEQ:%u\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid,
                               ev.u.file_fault.dev, (unsigned long long)ev.u.file_fault.ino,
                               (unsigned long long)ev.u.file_fault.pgoff, ev.u.file_fault.seq);
                        break;
                    case EVT_HANDLE_MM_FAULT_RET: {
                        unsigned long long pfn = 0, paddr = 0;
                        int prc = pagemap_get_pfn_cached(ev.h.tgid, ev.u.fault_ret.address, &pfn,
                                                          &pm_fd, &pm_tgid, sys_page_size);
                        if (prc == 0) {
                            paddr = pfn_to_phys_with_va(pfn, ev.u.fault_ret.address, sys_page_shift, sys_page_size);
                        }
                        if (prc == 0) {
                            printf("[FRET ] COMM:%-16s TGID:%-6u PID:%-6u DEV:0x%x INO:%llu PGOFF:%llu RET:0x%x ADDR:0x%llx PFN:%llu PADDR:0x%llx\n",
                                   ev.h.comm, ev.h.tgid, ev.h.pid,
                                   ev.u.fault_ret.dev, (unsigned long long)ev.u.fault_ret.ino,
                                   (unsigned long long)ev.u.fault_ret.pgoff, ev.u.fault_ret.ret,
                                   (unsigned long long)ev.u.fault_ret.address,
                                   (unsigned long long)pfn, (unsigned long long)paddr);
                        } else {
                            printf("[FRET ] COMM:%-16s TGID:%-6u PID:%-6u DEV:0x%x INO:%llu PGOFF:%llu RET:0x%x ADDR:0x%llx (no PFN)\n",
                                   ev.h.comm, ev.h.tgid, ev.h.pid,
                                   ev.u.fault_ret.dev, (unsigned long long)ev.u.fault_ret.ino,
                                   (unsigned long long)ev.u.fault_ret.pgoff, ev.u.fault_ret.ret,
                                   (unsigned long long)ev.u.fault_ret.address);
                        }
                        break;
                    }
                    case EVT_VFS_IO:
                        printf("[VFS  ] COMM:%-16s TGID:%-6u PID:%-6u %s DEV:0x%x INO:%llu POS:%llu LEN:%u SEQ:%u\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid,
                               ev.u.vfs_io.rw ? "W" : "R",
                               ev.u.vfs_io.dev, (unsigned long long)ev.u.vfs_io.ino,
                               (unsigned long long)ev.u.vfs_io.pos, ev.u.vfs_io.len, ev.u.vfs_io.seq);
                        break;
                    case EVT_PTE_SET:
                        printf("[PTE  ] COMM:%-16s TGID:%-6u PID:%-6u ADDR:0x%lx PFN:%lu PADDR:0x%lx PTE:0x%lx\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid,
                               ev.u.pte_set.address, ev.u.pte_set.pfn, ev.u.pte_set.paddr, ev.u.pte_set.pte_val);
                        break;
                    case EVT_FILEMAP_ADD:
                        printf("[FC+  ] COMM:%-16s TGID:%-6u PID:%-6u DEV:0x%x INO:%llu INDEX:%llu\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid,
                               ev.u.filemap_add.dev, (unsigned long long)ev.u.filemap_add.ino,
                               (unsigned long long)ev.u.filemap_add.index);
                        break;
                    case EVT_FILEMAP_DEL:
                        printf("[FC-  ] COMM:%-16s TGID:%-6u PID:%-6u DEV:0x%x INO:%llu INDEX:%llu\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid,
                               ev.u.filemap_del.dev, (unsigned long long)ev.u.filemap_del.ino,
                               (unsigned long long)ev.u.filemap_del.index);
                        break;
                    case EVT_SWAP_IN:
                        printf("[SWAP ] COMM:%-16s TGID:%-6u PID:%-6u ADDR:0x%lx\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid, ev.u.swap_in.address);
                        break;
                    case EVT_THP_COLLAPSE:
                        printf("[THP+C] COMM:%-16s TGID:%-6u PID:%-6u ORDER:%u\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid, ev.u.thp.order);
                        break;
                    case EVT_THP_SPLIT:
                        printf("[THP-S] COMM:%-16s TGID:%-6u PID:%-6u ORDER:%u\n",
                               ev.h.comm, ev.h.tgid, ev.h.pid, ev.u.thp.order);
                        break;
                }
            }

            // add to batch buffer (flush if full)
            if (raw_len + sizeof(ev) > max_raw) {
                // flush
                if (raw_len > 0) {
                    if (ac->out.enabled) {
                        if (ac->cfg.compress) {
                            if (gzwrite(ac->out.gzfp, raw, (unsigned)raw_len) <= 0) {
                                int gzerrnum = 0; const char *gzmsg = gzerror(ac->out.gzfp, &gzerrnum);
                                fprintf(stderr, "gzwrite failed: %s\n", gzmsg ? gzmsg : "unknown");
                            }
                            gzflush(ac->out.gzfp, Z_SYNC_FLUSH);
                        } else {
                            size_t w = fwrite(raw, 1, raw_len, ac->out.fp);
                            (void)w; fflush(ac->out.fp);
                        }
                    } else if (ac->cfg.compress) {
                        size_t out = zlib_compress_buf(raw, raw_len, comp, max_raw + (max_raw/8) + 64);
                        if (out == 0) {
                            fprintf(stderr, "compression failed (raw=%zu)\n", raw_len);
                        }
                    }
                }
                raw_len = 0; ev_count = 0; last_flush = now;
            }
            memcpy(raw + raw_len, &ev, sizeof(ev));
            raw_len += sizeof(ev);
            ev_count++;
        }

        // flush based on time/count
        if (ev_count >= ac->cfg.batch_events || (now - last_flush) / 1000000ULL >= (unsigned long long)ac->cfg.flush_ms) {
            if (raw_len > 0) {
                if (ac->out.enabled) {
                    if (ac->cfg.compress) {
                        if (gzwrite(ac->out.gzfp, raw, (unsigned)raw_len) <= 0) {
                            int gzerrnum = 0; const char *gzmsg = gzerror(ac->out.gzfp, &gzerrnum);
                            fprintf(stderr, "gzwrite failed: %s\n", gzmsg ? gzmsg : "unknown");
                        }
                        gzflush(ac->out.gzfp, Z_SYNC_FLUSH);
                    } else {
                        size_t w = fwrite(raw, 1, raw_len, ac->out.fp);
                        (void)w; fflush(ac->out.fp);
                    }
                } else if (ac->cfg.compress) {
                    size_t out = zlib_compress_buf(raw, raw_len, comp, max_raw + (max_raw/8) + 64);
                    if (out > 0) {
                        static unsigned long long seq = 0;
                        printf("flush #%llu: events=%zu raw=%zuB comp=%zuB ratio=%.2f\n",
                               ++seq, ev_count, raw_len, out, raw_len ? (double)out / (double)raw_len : 0.0);
                    }
                } else {
                    static unsigned long long seq2 = 0;
                    printf("flush #%llu: events=%zu raw=%zuB (no-compress, no-output)\n", ++seq2, ev_count, raw_len);
                }
            }
            raw_len = 0; ev_count = 0; last_flush = now;
        }
    }

    free(raw); free(comp);
    return NULL;
}

// read per-cpu array(map) sum
static int read_percpu_u64_sum(int map_fd, unsigned int index, unsigned long long *out_sum) {
    int ncpu = libbpf_num_possible_cpus();
    if (ncpu <= 0 || ncpu > 4096) return -1;
    unsigned long long *vals = (unsigned long long *)calloc(ncpu, sizeof(unsigned long long));
    if (!vals) return -1;
    int err = bpf_map_lookup_elem(map_fd, &index, vals);
    if (err == 0) {
        unsigned long long s = 0;
        for (int i = 0; i < ncpu; i++) s += vals[i];
        *out_sum = s;
    }
    free(vals);
    return err;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [-p PID ...] [-c COMM] [-t types] [-z] [-o path] [-B batch_kb] [-I flush_ms] [-Q queue]\n"
        "  -p, --pid       Target TGID (can repeat)\n"
        "  -c, --comm      Target comm (TASK_COMM_LEN<=16)\n"
        "  -t, --types     Comma list: fault,scan,alloc,io,ffault,fmap,filemap,swap,thp,thp_collapse,thp_split (default: io,ffault)\n"
        "  -z, --zlib      Enable zlib compression\n"
        "  -o, --output    Output file path (gz if -z, otherwise raw binary)\n"
        "  -B, --batch     Batch size in KB (default 64)\n"
        "  -I, --interval  Flush interval in ms (default 50)\n"
        "  -Q, --queue     Queue capacity in events (default 65536)\n"
        "  -v, --verbose   Print each event (slower)\n",
        prog);
}

static unsigned int parse_types(const char *s) {
    if (!s || !*s) return (1u<<EVT_BLOCK_IO) | (1u<<EVT_FILE_FAULT) | (1u<<EVT_HANDLE_MM_FAULT_RET) | (1u<<EVT_VFS_IO);
    unsigned int m = 0;
    char *dup = strdup(s);
    if (!dup) return m;
    for (char *tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
        if (strcmp(tok, "fault") == 0) m |= (1u<<EVT_HANDLE_MM_FAULT);
        else if (strcmp(tok, "scan") == 0) m |= (1u<<EVT_MM_VMSCAN_LRU_SHRINK_INACTIVE);
        else if (strcmp(tok, "alloc") == 0) m |= (1u<<EVT_MM_PAGE_ALLOC);
        else if (strcmp(tok, "io") == 0) m |= (1u<<EVT_BLOCK_IO);
        else if (strcmp(tok, "ffault") == 0) m |= (1u<<EVT_FILE_FAULT);
        else if (strcmp(tok, "fret") == 0) m |= (1u<<EVT_HANDLE_MM_FAULT_RET);
        else if (strcmp(tok, "pte") == 0) m |= (1u<<EVT_PTE_SET);
        else if (strcmp(tok, "vfs") == 0) m |= (1u<<EVT_VFS_IO);
        else if (strcmp(tok, "fmap") == 0 || strcmp(tok, "filemap") == 0 || strcmp(tok, "filecache") == 0) {
            m |= (1u<<EVT_FILEMAP_ADD) | (1u<<EVT_FILEMAP_DEL);
        } else if (strcmp(tok, "filemap_add") == 0) {
            m |= (1u<<EVT_FILEMAP_ADD);
        } else if (strcmp(tok, "filemap_del") == 0) {
            m |= (1u<<EVT_FILEMAP_DEL);
        } else if (strcmp(tok, "swap") == 0 || strcmp(tok, "swapin") == 0) {
            m |= (1u<<EVT_SWAP_IN);
        } else if (strcmp(tok, "thp") == 0) {
            m |= (1u<<EVT_THP_COLLAPSE) | (1u<<EVT_THP_SPLIT);
        } else if (strcmp(tok, "thp_collapse") == 0) {
            m |= (1u<<EVT_THP_COLLAPSE);
        } else if (strcmp(tok, "thp_split") == 0) {
            m |= (1u<<EVT_THP_SPLIT);
        }
    }
    free(dup);
    return m ? m : ((1u<<EVT_HANDLE_MM_FAULT) | (1u<<EVT_MM_VMSCAN_LRU_SHRINK_INACTIVE) | (1u<<EVT_MM_PAGE_ALLOC) | (1u<<EVT_BLOCK_IO) | (1u<<EVT_FILE_FAULT) | (1u<<EVT_HANDLE_MM_FAULT_RET) | (1u<<EVT_VFS_IO));
}

int main(int argc, char **argv) {
    struct mem_monitor_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    int err = 0;

    // parse options
    unsigned int pids[128]; size_t num_pids = 0;
    char comm[TASK_COMM_LEN] = {0};
    unsigned int types_mask = (1u<<EVT_BLOCK_IO) | (1u<<EVT_FILE_FAULT) | (1u<<EVT_HANDLE_MM_FAULT_RET) | (1u<<EVT_VFS_IO);
    int compress = 0, verbose = 0;
    size_t batch_kb = 64; int flush_ms = 50; size_t queue_cap = 65536;
    char out_path[4096] = {0};

    static struct option long_opts[] = {
        {"pid", required_argument, 0, 'p'},
        {"comm", required_argument, 0, 'c'},
        {"types", required_argument, 0, 't'},
        {"zlib", no_argument, 0, 'z'},
        {"batch", required_argument, 0, 'B'},
        {"interval", required_argument, 0, 'I'},
        {"queue", required_argument, 0, 'Q'},
        {"output", required_argument, 0, 'o'},
        {"verbose", no_argument, 0, 'v'},
        {0, 0, 0, 0}
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "p:c:t:zB:I:Q:o:v", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'p':
                if (num_pids < (sizeof(pids)/sizeof(pids[0]))) {
                    pids[num_pids++] = (unsigned int)strtoul(optarg, NULL, 10);
                }
                break;
            case 'c':
                strncpy(comm, optarg, TASK_COMM_LEN-1);
                break;
            case 't':
                types_mask = parse_types(optarg);
                break;
            case 'z':
                compress = 1; break;
            case 'B':
                batch_kb = (size_t)strtoul(optarg, NULL, 10); break;
            case 'I':
                flush_ms = atoi(optarg); break;
            case 'Q':
                queue_cap = (size_t)strtoull(optarg, NULL, 10); break;
            case 'o':
                strncpy(out_path, optarg, sizeof(out_path)-1); break;
            case 'v':
                verbose = 1; break;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (num_pids == 0 && comm[0] == '\0') {
        fprintf(stderr, "At least one of -p or -c is required.\n");
        print_usage(argv[0]);
        return 1;
    }

    libbpf_set_print(NULL);
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    skel = mem_monitor_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    err = mem_monitor_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load BPF skeleton: %d\n", err);
        goto cleanup;
    }

    // fill config map (index 0)
    struct config cfg = {0};
    cfg.enable_types = types_mask;
    if (comm[0] != '\0') { cfg.use_comm = 1; strncpy(cfg.target_comm, comm, TASK_COMM_LEN-1); }
    unsigned int k0 = 0;
    {
        int cfg_fd = bpf_map__fd(skel->maps.cfg);
        err = bpf_map_update_elem(cfg_fd, &k0, &cfg, BPF_ANY);
    }
    if (err) {
        fprintf(stderr, "Failed to update cfg map: %d\n", err);
        goto cleanup;
    }

    // inject PID targets (value 0 will be filled by BPF with start_time)
    for (size_t i = 0; i < num_pids; i++) {
        unsigned int tgid = pids[i]; unsigned long long st0 = 0;
        int tfd = bpf_map__fd(skel->maps.targets);
        err = bpf_map_update_elem(tfd, &tgid, &st0, BPF_ANY);
        if (err) { fprintf(stderr, "Failed to add target %u: %d\n", tgid, err); }
    }

    err = mem_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
        goto cleanup;
    }

    // prepare queue/thread
    event_queue_t q; if (eq_init(&q, queue_cap) != 0) { fprintf(stderr, "queue alloc failed\n"); err = -1; goto cleanup; }

    struct poller_ctx pctx = {0};
    pctx.queue = &q;

    rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, &pctx, NULL);
    if (!rb) { err = -1; fprintf(stderr, "Failed to create ring buffer\n"); goto cleanup_q; }
    pctx.rb = rb;

    struct agg_ctx actx = {0};
    actx.queue = &q; actx.skel = skel;
    actx.cfg.batch_bytes = batch_kb * 1024;
    actx.cfg.batch_events = 4096;
    actx.cfg.flush_ms = flush_ms;
    actx.cfg.compress = compress;
    actx.cfg.verbose = verbose;

    // output path handling
    if (out_path[0] != '\0') {
        actx.out.enabled = 1;
        strncpy(actx.out.path, out_path, sizeof(actx.out.path)-1);
        if (compress) {
            actx.out.gzfp = gzopen(actx.out.path, "wb1"); // fast compression
            if (!actx.out.gzfp) { fprintf(stderr, "failed to open gzip output: %s\n", actx.out.path); err = -1; goto cleanup_rb; }
        } else {
            actx.out.fp = fopen(actx.out.path, "wb");
            if (!actx.out.fp) { fprintf(stderr, "failed to open output: %s\n", actx.out.path); err = -1; goto cleanup_rb; }
        }
    }

    pthread_t agg_th;
    if (pthread_create(&agg_th, NULL, aggregator_thread, &actx) != 0) {
        fprintf(stderr, "failed to start aggregator thread\n");
        err = -1; goto cleanup_rb;
    }

    printf("Monitoring... Ctrl-C to stop. types=0x%x zlib=%d batch=%zub interval=%dms queue=%zu\n",
           types_mask, compress, actx.cfg.batch_bytes, actx.cfg.flush_ms, queue_cap);
    if (actx.out.enabled) {
        printf("Output: %s (%s)\n", actx.out.path, compress ? "gzip" : "raw");
    }

    // poll loop (single thread)
    while (!exiting) {
        int pr = ring_buffer__poll(rb, 100);
        if (pr == -EINTR) break;
        if (pr < 0) { fprintf(stderr, "ringbuf poll error: %d\n", pr); break; }

        // periodically read drop counter (per-CPU sum)
        static unsigned long long tick = 0;
        if ((++tick % 10) == 0) {
            int dfd = bpf_map__fd(skel->maps.dropcnt);
            if (dfd >= 0) {
                unsigned long long rb_full = 0, filtered = 0;
                if (read_percpu_u64_sum(dfd, 0, &rb_full) == 0 && read_percpu_u64_sum(dfd, 1, &filtered) == 0) {
                    printf("drops: ringbuf_full=%llu filtered=%llu\n", rb_full, filtered);
                }
            }
        }
    }

    // 종료 처리
    exiting = true;
    eq_close(&q);
    pthread_join(agg_th, NULL);

    if (actx.out.enabled) {
        if (actx.out.gzfp) gzclose(actx.out.gzfp);
        if (actx.out.fp) fclose(actx.out.fp);
    }

cleanup_rb:
    ring_buffer__free(rb);
cleanup_q:
    eq_destroy(&q);
cleanup:
    mem_monitor_bpf__destroy(skel);
    return err ? 1 : 0;
}
