#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <algorithm>
#include <random>
#include <chrono>

// =========================================================================
// КЛАСС BIGINT (Замена boost::multiprecision::cpp_int)
// =========================================================================

class BigInt
{
private:
  // Храним число в 32-битных словах, младшее слово первым (Little-Endian)
  std::vector<uint32_t> data;

  void trim()
  {
    while (!data.empty() && data.back() == 0)
    {
      data.pop_back();
    }
  }

public:
  BigInt() {}
  BigInt(uint64_t val)
  {
    if (val > 0)
    {
      data.push_back(val & 0xFFFFFFFF);
      if (val >> 32)
        data.push_back(val >> 32);
    }
  }

  bool isZero() const { return data.empty(); }

  // Сравнение
  bool operator==(const BigInt &other) const { return data == other.data; }
  bool operator!=(const BigInt &other) const { return !(*this == other); }
  bool operator<(const BigInt &other) const
  {
    if (data.size() != other.data.size())
      return data.size() < other.data.size();
    for (int i = (int)data.size() - 1; i >= 0; --i)
    {
      if (data[i] != other.data[i])
        return data[i] < other.data[i];
    }
    return false;
  }
  bool operator>=(const BigInt &other) const { return !(*this < other); }
  bool operator>(const BigInt &other) const { return other < *this; }
  bool operator<=(const BigInt &other) const { return !(other < *this); }

  // Сложение
  BigInt operator+(const BigInt &other) const
  {
    BigInt res;
    size_t max_len = std::max(data.size(), other.data.size());
    res.data.resize(max_len, 0);
    uint64_t carry = 0;
    for (size_t i = 0; i < max_len || carry; ++i)
    {
      uint64_t sum = carry;
      if (i < data.size())
        sum += data[i];
      if (i < other.data.size())
        sum += other.data[i];
      if (i < res.data.size())
        res.data[i] = sum & 0xFFFFFFFF;
      else
        res.data.push_back(sum & 0xFFFFFFFF);
      carry = sum >> 32;
    }
    res.trim();
    return res;
  }

  // Вычитание (предполагается *this >= other)
  BigInt operator-(const BigInt &other) const
  {
    BigInt res = *this;
    uint64_t borrow = 0;
    for (size_t i = 0; i < res.data.size(); ++i)
    {
      uint64_t sub = borrow;
      if (i < other.data.size())
        sub += other.data[i];
      if (res.data[i] >= sub)
      {
        res.data[i] -= sub;
        borrow = 0;
      }
      else
      {
        res.data[i] = res.data[i] + 0x100000000ULL - sub;
        borrow = 1;
      }
    }
    res.trim();
    return res;
  }

  // Умножение
  BigInt operator*(const BigInt &other) const
  {
    BigInt res;
    if (isZero() || other.isZero())
      return res;
    res.data.resize(data.size() + other.data.size(), 0);
    for (size_t i = 0; i < data.size(); ++i)
    {
      uint64_t carry = 0;
      for (size_t j = 0; j < other.data.size() || carry; ++j)
      {
        uint64_t cur = res.data[i + j] +
                       (uint64_t)data[i] * (j < other.data.size() ? other.data[j] : 0) +
                       carry;
        res.data[i + j] = cur & 0xFFFFFFFF;
        carry = cur >> 32;
      }
    }
    res.trim();
    return res;
  }

  // Деление на uint32_t (для сдвигов и мелких операций)
  BigInt divSmall(uint32_t divisor)
  {
    BigInt res;
    res.data.resize(data.size());
    uint64_t rem = 0;
    for (int i = (int)data.size() - 1; i >= 0; --i)
    {
      uint64_t cur = (rem << 32) | data[i];
      res.data[i] = cur / divisor;
      rem = cur % divisor;
    }
    res.trim();
    return res;
  }

  // Взятие остатка по модулю (упрощенное, для маленьких модулей)
  BigInt operator%(const BigInt &mod) const
  {
    BigInt div = *this;
    while (div >= mod)
    {
      div = div - mod;
    }
    return div;
  }

  // Возведение в степень по модулю (a^b mod m)
  static BigInt modPow(BigInt base, BigInt exp, const BigInt &mod)
  {
    BigInt result(1);
    base = base % mod;
    while (!exp.isZero())
    {
      if ((exp.data[0] & 1) == 1)
      {
        result = (result * base) % mod;
      }
      base = (base * base) % mod;
      exp = exp.divSmall(2);
    }
    return result;
  }

  // Перевод из массива байт в BigInt (Big-Endian)
  static BigInt fromBytes(const uint8_t *bytes, size_t size)
  {
    BigInt res;
    for (int i = (int)size - 1; i >= 0; --i)
    {
      res = res + BigInt(bytes[i]);
      if (i > 0)
        res = res.divSmall(1); // Заглушка
    }
    return res;
  }

  // Перевод из BigInt в массив байт (Big-Endian)
  void toBytes(std::vector<uint8_t> &out, size_t max_size = 0) const
  {
    out.clear();
    BigInt temp = *this;
    while (!temp.isZero())
    {
      out.push_back(temp.data[0] & 0xFF);
      temp = temp.divSmall(256);
    }
    if (max_size > 0)
    {
      while (out.size() < max_size)
        out.push_back(0);
    }
    std::reverse(out.begin(), out.end());
  }
};

// =========================================================================
// КОНСТАНТЫ И СТРУКТУРЫ
// =========================================================================

using Byte = std::uint8_t;
constexpr int RSA_BITS = 4096;
constexpr int RSA_BYTES = 512;
constexpr int HASH_BYTES = 32;

struct RSAKey
{
  BigInt n, e, d;
  BigInt p, q;
  BigInt dp, dq, qInv;
};

using RSABytes = std::array<Byte, RSA_BYTES>;
using Hash256 = std::array<Byte, HASH_BYTES>;

// =========================================================================
// ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
// =========================================================================

BigInt bytesToBigInt(const Byte *data, std::size_t size)
{
  BigInt result = 0;
  for (std::size_t i = 0; i < size; ++i)
  {
    result = (result * BigInt(256)) + BigInt(data[i]);
  }
  return result;
}

RSABytes bigIntToBytes(BigInt value)
{
  RSABytes result{};
  std::vector<uint8_t> temp;
  value.toBytes(temp, RSA_BYTES);
  std::copy(temp.begin(), temp.end(), result.begin());
  return result;
}

// =========================================================================
// ЗАГЛУШКИ ДЛЯ ФУНКЦИЙ (Требуют реализации)
// =========================================================================

RSAKey generateRSAKey()
{
  // Генерация ключей RSA-4096 вручную — это ОЧЕНЬ долго.
  // Возвращаем фиктивные ключи для компиляции.
  RSAKey key;
  key.n = BigInt(1); // Замените на реальную генерацию
  key.e = BigInt(65537);
  key.d = BigInt(1);
  key.p = BigInt(1);
  key.q = BigInt(1);
  key.dp = BigInt(1);
  key.dq = BigInt(1);
  key.qInv = BigInt(1);
  return key;
}

bool oaepEncode(const std::vector<Byte> &message, RSABytes &encoded)
{
  std::fill(encoded.begin(), encoded.end(), 0);
  size_t size_to_copy = std::min(message.size(), (size_t)RSA_BYTES);
  std::copy(message.begin(), message.begin() + size_to_copy, encoded.begin());
  return true;
}

bool oaepDecode(const RSABytes &encoded, std::vector<Byte> &message)
{
  message.clear();
  for (Byte b : encoded)
  {
    if (b != 0)
      message.push_back(b);
  }
  return true;
}

BigInt rsaEncrypt(const BigInt &message, const RSAKey &key)
{
  return BigInt::modPow(message, key.e, key.n);
}

bool rsaDecryptCRT(const BigInt &cipher, const RSAKey &key, BigInt &message, bool simulateFault = false)
{
  // В реальности здесь должна быть CRT, но для самописного BigInt это слишком сложно.
  // Используем обычное возведение в степень.
  message = BigInt::modPow(cipher, key.d, key.n);

  if (simulateFault)
  {
    message = message + BigInt(1); // Имитация ошибки
  }

  BigInt check = BigInt::modPow(message, key.e, key.n);
  return check == cipher;
}

// =========================================================================
// MAIN
// =========================================================================

void printHex(const RSABytes &data)
{
  for (Byte byte : data)
  {
    std::cout << std::hex << std::setw(2) << std::setfill('0')
              << static_cast<int>(byte);
  }
  std::cout << std::dec << '\n';
}

int main()
{
  std::cout << "RSA-4096, variant 6 (Custom BigInt)\n";
  std::cout << "Generating keys (this WILL take hours if implemented)...\n";
  RSAKey key = generateRSAKey();

  std::string text = "Hello RSA!";
  std::vector<Byte> message(text.begin(), text.end());
  std::cout << "Original: " << text << "\n\n";

  RSABytes encoded{};
  if (!oaepEncode(message, encoded))
  {
    std::cout << "OAEP encoding error\n";
    return 1;
  }

  BigInt m = bytesToBigInt(encoded.data(), encoded.size());
  BigInt c = rsaEncrypt(m, key);
  RSABytes cipher = bigIntToBytes(c);

  std::cout << "Encrypted (HEX):\n";
  printHex(cipher);

  BigInt decryptedNumber;
  if (!rsaDecryptCRT(c, key, decryptedNumber))
  {
    std::cout << "Fault Injection detected\n";
    return 1;
  }

  RSABytes decryptedBlock = bigIntToBytes(decryptedNumber);
  std::vector<Byte> decryptedMessage;
  if (!oaepDecode(decryptedBlock, decryptedMessage))
  {
    std::cout << "OAEP decoding error\n";
    return 1;
  }

  std::string result(decryptedMessage.begin(), decryptedMessage.end());
  std::cout << "\nDecrypted: " << result << '\n';

  BigInt damagedResult;
  bool faultPassed = rsaDecryptCRT(c, key, damagedResult, true);
  std::cout << "Fault test: "
            << (faultPassed ? "ERROR (Fault not detected)" : "fault was blocked") << '\n';

  return 0;
}