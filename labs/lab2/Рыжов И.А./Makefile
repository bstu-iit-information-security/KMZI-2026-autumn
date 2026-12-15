CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Iinclude
LDLIBS ?= -ladvapi32

SRCS := src/rsa_math.cpp src/sha384.cpp src/oaep.cpp src/rsa_core.cpp src/main.cpp
HDRS := include/rsa_math.hpp include/sha384.hpp include/oaep.hpp include/rsa_core.hpp \
        include/key4096.hpp include/oaep_vector.hpp

.PHONY: all clean run

all: lab2

lab2: $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) -o $@ $(SRCS) $(LDLIBS)

run: lab2
	./lab2

clean:
	rm -f lab2 lab2.exe
