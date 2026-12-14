CXXFLAGS = -std=c++17 -O2 -Wall -Wextra
tls_client: tls_client.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ -lssl -lcrypto
