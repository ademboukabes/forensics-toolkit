/* Self-test victim: a small "ransomware" that encrypts two secrets, wipes
 * the plaintexts and the raw keys, then writes its own ELF core dump (the
 * way the kernel would, anonymous and writable mappings only).
 *
 *   victim <core out> <aes secret file> <rc4 secret file> <stolen plaintext> <stolen file out>
 *
 * - secret 1: zlib-compressed, AES-256-CBC (OpenSSL AES_KEY schedule kept in memory)
 * - secret 2: RC4 (OpenSSL RC4_KEY state kept in memory, AFTER the encryption)
 * - stolen file: a third secret, AES-256-CTR (same key) with the 8-byte nonce in
 *   front, written to disk (to be decrypted with the key found in the core)
 */
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/rc4.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#if defined(__aarch64__)
#define MACHINE EM_AARCH64
#elif defined(__x86_64__)
#define MACHINE EM_X86_64
#else
#error "64-bit x86 or arm only"
#endif

static size_t read_file(const char *path, unsigned char *buf, size_t max) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); exit(1); }
    ssize_t n = read(fd, buf, max);
    close(fd);
    unlink(path); /* the plaintext must only survive encrypted */
    return n > 0 ? (size_t)n : 0;
}

struct region { uint64_t start, end; };

/* zlib allocator that wipes what it frees: no plaintext left in its window */
static voidpf wipe_alloc(voidpf o, uInt items, uInt size) {
    (void)o;
    size_t *p = calloc(1, (size_t)items * size + sizeof(size_t));
    if (!p) return Z_NULL;
    *p = (size_t)items * size;
    return p + 1;
}
static void wipe_free(voidpf o, voidpf addr) {
    (void)o;
    size_t *p = (size_t *)addr - 1;
    memset(p, 0, *p + sizeof(size_t));
    free(p);
}

static size_t deflate_wiped(const unsigned char *in, size_t n, unsigned char *out, size_t max) {
    z_stream zs = {0};
    zs.zalloc = wipe_alloc;
    zs.zfree = wipe_free;
    deflateInit(&zs, 9);
    zs.next_in = (Bytef *)in;
    zs.avail_in = n;
    zs.next_out = out;
    zs.avail_out = max;
    deflate(&zs, Z_FINISH);
    size_t len = zs.total_out;
    deflateEnd(&zs);
    return len;
}

static void write_core(const char *out, const char *argv0) {
    struct region regs[256];
    int nreg = 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[512];
    while (maps && fgets(line, sizeof line, maps) && nreg < 256) {
        uint64_t s, e;
        char perms[5], path[300] = "";
        if (sscanf(line, "%lx-%lx %4s %*s %*s %*s %299[^\n]", &s, &e, perms, path) < 3) continue;
        if (perms[0] != 'r') continue;
        if (strstr(path, "[vvar") || strstr(path, "[vsyscall") || strstr(path, "[vdso")) continue;
        /* kernel default (coredump_filter 0x33): anonymous memory and written data */
        if (path[0] == '/' && perms[1] != 'w') continue;
        regs[nreg].start = s;
        regs[nreg].end = e;
        nreg++;
    }
    if (maps) fclose(maps);

    int mem = open("/proc/self/mem", O_RDONLY);
    FILE *f = fopen(out, "wb");
    if (mem < 0 || !f) { perror("core"); exit(1); }

    /* NT_PRPSINFO, 64-bit layout */
    unsigned char prpsinfo[136] = {0};
    int32_t pid = getpid();
    memcpy(prpsinfo + 28, &pid, 4);
    strncpy((char *)prpsinfo + 40, "victim", 16);
    snprintf((char *)prpsinfo + 56, 80, "%s --encrypt /home/user/secret", argv0);
    size_t note_sz = 12 + 8 + sizeof prpsinfo;

    Elf64_Ehdr eh = {0};
    memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_CORE;
    eh.e_machine = MACHINE;
    eh.e_version = EV_CURRENT;
    eh.e_phoff = sizeof eh;
    eh.e_ehsize = sizeof eh;
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = nreg + 1;
    fwrite(&eh, sizeof eh, 1, f);

    uint64_t off = sizeof eh + (nreg + 1) * sizeof(Elf64_Phdr);
    Elf64_Phdr note = {0};
    note.p_type = PT_NOTE;
    note.p_offset = off;
    note.p_filesz = note_sz;
    fwrite(&note, sizeof note, 1, f);
    off = (off + note_sz + 4095) & ~4095UL;
    for (int i = 0; i < nreg; i++) {
        Elf64_Phdr ph = {0};
        ph.p_type = PT_LOAD;
        ph.p_flags = PF_R | PF_W;
        ph.p_offset = off;
        ph.p_vaddr = regs[i].start;
        ph.p_filesz = ph.p_memsz = regs[i].end - regs[i].start;
        ph.p_align = 4096;
        fwrite(&ph, sizeof ph, 1, f);
        off += ph.p_filesz;
    }
    uint32_t nh[3] = {5, sizeof prpsinfo, NT_PRPSINFO};
    fwrite(nh, sizeof nh, 1, f);
    fwrite("CORE\0\0\0\0", 8, 1, f);
    fwrite(prpsinfo, sizeof prpsinfo, 1, f);
    long pos = ftell(f);
    long first = (pos + 4095) & ~4095L;
    static unsigned char zero[4096];
    fwrite(zero, first - pos, 1, f);
    static unsigned char page[1 << 16];
    for (int i = 0; i < nreg; i++) {
        for (uint64_t a = regs[i].start; a < regs[i].end; a += sizeof page) {
            size_t n = regs[i].end - a < sizeof page ? regs[i].end - a : sizeof page;
            if (pread(mem, page, n, (off_t)a) != (ssize_t)n) memset(page, 0, n);
            fwrite(page, n, 1, f);
        }
    }
    fclose(f);
    close(mem);
}

int main(int argc, char **argv) {
    if (argc != 6) { fprintf(stderr, "usage: victim core aes_secret rc4_secret stolen_plain stolen_out\n"); return 2; }
    unsigned char *s1 = calloc(1, 8192), *s2 = calloc(1, 8192), *s3 = calloc(1, 8192);
    size_t n1 = read_file(argv[2], s1, 8191), n2 = read_file(argv[3], s2, 8191), n3 = read_file(argv[4], s3, 8191);

    /* --- secret 1: zlib + AES-256-CBC ------------------------------------ */
    unsigned char *key = malloc(32), iv[16];
    unsigned char *job_iv = malloc(16); /* kept in the job context, like most tools do */
    RAND_bytes(key, 32);
    RAND_bytes(iv, 16);
    memcpy(job_iv, iv, 16);
    AES_KEY *ek = malloc(sizeof(AES_KEY));
    AES_set_encrypt_key(key, 256, ek);

    size_t zmax = compressBound(n1);
    unsigned char *z = malloc(zmax + 16);
    size_t zlen = deflate_wiped(s1, n1, z, zmax);
    size_t pad = 16 - zlen % 16;
    memset(z + zlen, (int)pad, pad);
    size_t clen = zlen + pad;
    unsigned char *ct1 = malloc(clen);
    AES_cbc_encrypt(z, ct1, clen, ek, iv, AES_ENCRYPT);
    memset(z, 0, clen);
    free(z);

    /* --- stolen file: AES-256-CTR, nonce in front -------------------------- */
    unsigned char ctr[16] = {0}, nonce[8], ecount[16];
    RAND_bytes(nonce, 8);
    memcpy(ctr, nonce, 8);
    unsigned char *stolen = malloc(n3);
    unsigned int num = 0;
    for (size_t i = 0; i < n3; i++) {
        if (num == 0) {
            AES_encrypt(ctr, ecount, ek);
            for (int k = 15; k >= 8; k--) if (++ctr[k]) break;
        }
        stolen[i] = s3[i] ^ ecount[num];
        num = (num + 1) % 16;
    }
    FILE *sf = fopen(argv[5], "wb");
    fwrite(nonce, 8, 1, sf);
    fwrite(stolen, n3, 1, sf);
    fclose(sf);
    memset(stolen, 0, n3);
    memset(s3, 0, 8192);
    memset(ecount, 0, 16);
    memset(s1, 0, 8192);
    memset(key, 0, 32); /* only the expanded schedule stays in memory */

    /* --- secret 2: RC4 ----------------------------------------------------- */
    unsigned char rkey[16];
    RAND_bytes(rkey, 16);
    RC4_KEY *rk = malloc(sizeof(RC4_KEY));
    RC4_set_key(rk, 16, rkey);
    memset(rkey, 0, 16);
    unsigned char *ct2 = malloc(n2);
    RC4(rk, n2, s2, ct2);
    memset(s2, 0, 8192);

    write_core(argv[1], argv[0]);
    printf("aes ct %zu bytes at %p (iv at %p), rc4 ct %zu bytes at %p\n", clen, (void *)ct1, (void *)job_iv,
           n2, (void *)ct2);
    return 0;
}
