# ЛР №3. Вариант 1

ECDH и подпись по СТБ 34.101.45 на secp256k1. Точки в аффинных координатах,
скалярное умножение — лестницей Монтгомери. Внешних крипто-библиотек нет,
из Boost только `cpp_int`.

## Сборка

```bash
g++ -O2 -std=c++17 -I /path/to/boost main.cpp -o lab3
./lab3
```

Под Windows собирал с Boost 1.89:

```powershell
g++ -O2 -std=c++17 -I C:\boost_1_89_0 main.cpp -o lab3.exe
.\lab3.exe
```

## Что делает

Проверяет, что генератор лежит на кривой, гоняет ECDH (`KA = dA*QB`, `KB = dB*QA`)
и сравнивает секреты. Потом подпись по СТБ на том же ключе: нормальная должна
провериться, а подпись с изменённым `s` — нет.

## Вывод

```
Variant 1: STB 34.101.45, affine, Montgomery ladder
Curve: secp256k1
...
KA  = 9f7883ad25d3051f3acf0d22578b4ae4df041fef0c91b07076099b8a2def08a6
KB  = 9f7883ad25d3051f3acf0d22578b4ae4df041fef0c91b07076099b8a2def08a6
match: yes
...
verify: OK
tampered s: REJECTED
```
