CXX      := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Wpedantic -Isrc
LDLIBS   := -lcrypto

LIB_SRC := src/numtheory.cpp src/rsa_core.cpp src/oaep.cpp src/sha256.cpp src/rng.cpp src/rsa_oaep.cpp
LIB_OBJ := $(LIB_SRC:.cpp=.o)

all: demo test_all bench_ct

demo: src/main.o $(LIB_OBJ)
	$(CXX) $^ -o $@ $(LDLIBS)

test_all: tests/test_all.o $(LIB_OBJ)
	$(CXX) $^ -o $@ $(LDLIBS)

bench_ct: tests/bench_ct.o $(LIB_OBJ)
	$(CXX) $^ -o $@ $(LDLIBS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

check: test_all
	./test_all

clean:
	rm -f src/*.o tests/*.o demo test_all bench_ct

.PHONY: all check clean
