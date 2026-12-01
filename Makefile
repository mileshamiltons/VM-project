CXX = g++
CXXFLAGS = -std=c++14 -Wall -Wextra -O2

.PHONY: all test clean

# The assignment's required executable is built by running: make
all: vmtrace

vmtrace: main.cpp
	$(CXX) $(CXXFLAGS) main.cpp -o vmtrace

# Optional NASM test program used to check 64-bit assembly setup.
test: short-loop

short-loop: short-loop.o
	ld -o short-loop short-loop.o

short-loop.o: short-loop.asm
	nasm -f elf64 short-loop.asm -o short-loop.o

clean:
	rm -f vmtrace short-loop short-loop.o
