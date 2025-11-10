// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/random.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	int ok = 1;

	if (((char *)elf_contents)[0] != 0177)
		ok = 0;
	if (((char *)elf_contents)[1] != 'E')
		ok = 0;
	if (((char *)elf_contents)[2] != 'L')
		ok = 0;
	if (((char *)elf_contents)[3] != 'F')
		ok = 0;

	if (!ok) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}

	if (((char *)elf_contents)[4] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}
	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	Elf64_Ehdr *header = (Elf64_Ehdr *)elf_contents;
	Elf64_Phdr *table = (Elf64_Phdr *)((char *)elf_contents + header->e_phoff);

	int fd = open(filename, O_RDONLY);

	if (fd < 0) {
		perror("open");
		exit(1);
	}

	long load_base = 0;

	if (header->e_type == ET_DYN) {
		getrandom(&load_base, 8, 0);

		load_base = load_base & 0x7fffffffffff;
		load_base = load_base | 0x0000550000000000;
		size_t unaligned = load_base % 4096;

		load_base = load_base - unaligned;
	}

	for (int i = 0; i < header->e_phnum; i++) {
		size_t unaligned = (table[i].p_vaddr + load_base) % 4096;

		if (table[i].p_type == PT_LOAD) {
			long addr = table[i].p_vaddr - unaligned + load_base;
			size_t size = table[i].p_memsz + unaligned;

			void *ptr_aligned = mmap((void *)addr, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, table[i].p_offset - unaligned);

			memcpy(ptr_aligned + unaligned, elf_contents + table[i].p_offset, table[i].p_filesz);

			if (table[i].p_memsz > table[i].p_filesz)
				memset(ptr_aligned + unaligned + table[i].p_filesz, 0, table[i].p_memsz - table[i].p_filesz);
		}
	}

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	for (int i = 0; i < header->e_phnum; i++) {
		int protection_flags = 0;

		if (table[i].p_type == PT_LOAD) {
			if (table[i].p_flags & PF_R)
				protection_flags = protection_flags + PROT_READ;
			if (table[i].p_flags & PF_W)
				protection_flags = protection_flags + PROT_WRITE;
			if (table[i].p_flags & PF_X)
				protection_flags = protection_flags + PROT_EXEC;

			size_t unaligned = (table[i].p_vaddr + load_base) % 4096;
			long addr = table[i].p_vaddr - unaligned + load_base;
			size_t size = table[i].p_memsz + unaligned;

			mprotect((void *)addr, size, protection_flags);
		}
	}
	close(fd);

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */

	struct rlimit limit;

	getrlimit(RLIMIT_STACK, &limit);
	void *sp = mmap(NULL, limit.rlim_cur, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	char *stack = (char *)sp + limit.rlim_cur;
	char *addresses[argc];
	int cnt = 0;

	while (envp[cnt] != NULL)
		cnt++;

	int i = 0;
	char *envp_addr[cnt];

	while (i < cnt) {
		char *cp = envp[cnt - i - 1];
		int len = strlen(envp[cnt - i - 1]);

		len++;
		stack = stack - len;

		for (int j = 0; j < len; j++)
			stack[j] = cp[j];
		envp_addr[cnt - i - 1] = stack;

		i++;
	}
	i = 0;

	while (i < argc) {
		int len = 0;
		char *cp = argv[argc - i - 1];

		while (*cp != '\0') {
			len++;
			cp++;
		}
		len++;

		stack = stack - len;
		char *string = argv[argc - i - 1];

		for (int j = 0; j < len; j++)
			stack[j] = string[j];
		addresses[argc - i - 1] = stack;

		i++;
	}
	const char *platform = "x86_64";

	stack = stack - strlen(platform) - 1;

	char *platform_addr = stack;
	unsigned char random[16];

	getrandom(random, 16, 0);
	stack = stack - 16;

	for (int j = 0; j < 16; j++)
		stack[j] = random[j];

	char *random_addr = stack;

	unsigned long addr = (unsigned long)stack;

	addr = addr - addr % 16;
	stack = (char *)addr;

	stack = stack - 8; *(long *)stack = 0L;
	stack = stack - 8; *(long *)stack = (long)AT_NULL;

	stack = stack - 8; *(long *)stack = (long)platform_addr;
	stack = stack - 8; *(long *)stack = (long)AT_PLATFORM;

	stack = stack - 8; *(long *)stack = (long)addresses[0];
	stack = stack - 8; *(long *)stack = (long)AT_EXECFN;

	stack = stack - 8; *(long *)stack = (long)random_addr;
	stack = stack - 8; *(long *)stack = (long)AT_RANDOM;

	stack = stack - 8; *(long *)stack = (long)getegid();
	stack = stack - 8; *(long *)stack = (long)AT_EGID;

	stack = stack - 8; *(long *)stack = (long)getgid();
	stack = stack - 8; *(long *)stack = (long)AT_GID;

	stack = stack - 8; *(long *)stack = (long)geteuid();
	stack = stack - 8; *(long *)stack = (long)AT_EUID;

	stack = stack - 8; *(long *)stack = (long)getuid();
	stack = stack - 8; *(long *)stack = (long)AT_UID;

	stack = stack - 8; *(long *)stack = (long)header->e_entry + load_base;
	stack = stack - 8; *(long *)stack = (long)AT_ENTRY;

	stack = stack - 8; *(long *)stack = load_base;
	stack = stack - 8; *(long *)stack = (long)AT_BASE;

	stack = stack - 8; *(long *)stack = (long)header->e_phnum;
	stack = stack - 8; *(long *)stack = (long)AT_PHNUM;

	stack = stack - 8; *(long *)stack = (long)header->e_phentsize;
	stack = stack - 8; *(long *)stack = (long)AT_PHENT;

	if (header->e_type == ET_DYN) {
		stack = stack - 8;
		*(long *)stack = (long)load_base + header->e_phoff;
	} else {
		stack = stack - 8;
		*(long *)stack = (long)table;
	}
	stack = stack - 8; *(long *)stack = (long)AT_PHDR;

	stack = stack - 8; *(long *)stack = 4096L;
	stack = stack - 8; *(long *)stack = (long)AT_PAGESZ;

	stack = stack - 8;
	*(long *)stack = (long)NULL;

	for (i = 0; i < cnt; i++) {
		stack = stack - 8;
		*(long *)stack = (long)envp_addr[cnt - i - 1];
	}

	stack = stack - 8;
	*(long *)stack = (long)NULL;

	i = 0;
	while (i < argc) {
		stack = stack - 8;
		*(long *)stack = (long)addresses[argc - i - 1];
		i++;
	}
	stack = stack - 8;
	*(long *)stack = (long)argc;

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())header->e_entry + load_base;

	sp = stack;

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
