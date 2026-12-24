CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra

luau-vreader: main.c offsets.h
	$(CC) $(CFLAGS) -o $@ main.c

clean:
	rm -f luau-vreader
