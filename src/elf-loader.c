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

	for (int i = 0; i < header->e_phnum; i++) {
		size_t unaligned = table[i].p_vaddr % 4096;

		if (table[i].p_type == PT_LOAD) {
			uintptr_t addr = table[i].p_vaddr - unaligned;
			size_t size = table[i].p_memsz + unaligned;

			void *ptr_aligned = mmap((void *)addr, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, table[i].p_offset - unaligned);

			memcpy(ptr_aligned + unaligned, elf_contents + table[i].p_offset, table[i].p_filesz);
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

		if(table[i].p_type == PT_LOAD) {
			if (table[i].p_flags & PF_R)
				protection_flags = protection_flags + 1;
			if (table[i].p_flags & PF_W)
				protection_flags = protection_flags + 2;
			if (table[i].p_flags & PF_X)
				protection_flags = protection_flags + 4;

			mprotect(table[i].p_vaddr, table[i].p_memsz, protection_flags);
		}
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	void *sp = NULL;

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())header->e_entry;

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
