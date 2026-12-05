# Example Output Snapshots

Captured from [usage.cpp](usage.cpp) and [operations.cpp](operations.cpp). Each example uses the fixed demonstration values `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`; they are public test values, not secrets. With these fixed inputs and settings, the current implementation produces deterministic output. The low-bit sample's separate output is in [low_bits_plus_expansion.md](low_bits_plus_expansion.md#runnable-companion-and-captured-output).

Distinct-byte counts and Shannon entropy are descriptive statistics for each short ciphertext sample, not security metrics. See the [security assessment](../SECURITY_ASSESSMENT.md).

## `usage_example`

### Alice's Adventures in Wonderland

Plaintext:

```text
Alice was beginning to get very tired of sitting by her sister on the bank, and of having nothing to do: once or twice she had peeped into the book her sister was reading, but it had no pictures or conversations in it.
```

Statistics: 218 plaintext bytes, 218 ciphertext bytes, 1.000x size ratio, 145 distinct ciphertext byte values, 7.018 bits/byte Shannon entropy.

```text
00000000  15 f1 dc 00 f1 de d1 b4 38 d1 02 a6 43 b6 6c 56  |........8...C.lV|
00000010  5f 48 ea b6 33 9d 31 45 2d 87 93 fc ec 07 a9 6c  |_H..3.1E-......l|
00000020  53 54 a9 21 6f 75 10 cf db 08 dd 0e 88 c2 d6 24  |ST.!ou.........$|
00000030  03 f4 40 f1 03 f1 cf 26 57 e9 5b 9c 8f 55 29 f3  |..@....&W.[..U).|
00000040  19 55 67 6a f0 a9 77 4b 64 11 6f fa 0a 5a 73 03  |.Ugj..wKd.o..Zs.|
00000050  c6 c1 5b 7e 6b 42 38 d4 c2 f4 05 10 89 06 28 76  |..[~kB8.......(v|
00000060  5d 28 46 78 96 05 96 0e 4d ce a5 47 b4 86 f6 0a  |](Fx....M..G....|
00000070  05 7b aa 2b bb 61 f4 e9 34 41 96 ad e8 b5 1c 01  |.{.+.a..4A......|
00000080  e5 28 e4 b5 06 70 a8 92 6b cd fe cf 67 f4 7d 4f  |.(...p..k...g.}O|
00000090  d8 78 fe 7c 0d 48 2b 75 9f ab c5 3f ed 83 63 72  |.x.|.H+u...?..cr|
000000a0  7d 8c e6 09 1c 82 e5 8a a7 eb 83 d1 fb 01 28 54  |}.............(T|
000000b0  a3 0d 28 49 b7 3f 06 56 e4 0c fd 19 ca e6 17 7b  |..(I.?.V.......{|
000000c0  ae 94 94 7d 34 45 0e 0e be 4e 64 eb 4e a9 2c 70  |...}4E...Nd.N.,p|
000000d0  c1 4a 11 86 4e 99 90 a6 69 1a                    |.J..N...i.|
```

### Pride and Prejudice

Plaintext:

```text
It is a truth universally acknowledged, that a single man in possession of a good fortune, must be in want of a wife.
```

Statistics: 117 plaintext bytes, 117 ciphertext bytes, 1.000x size ratio, 89 distinct ciphertext byte values, 6.372 bits/byte Shannon entropy.

```text
00000000  cd de 8c 5e 1a 28 54 39 c7 e2 58 a4 13 62 6f 52  |...^.(T9..X..boR|
00000010  5f a3 77 d0 b4 15 35 f3 15 57 41 bb 78 4e 57 f5  |_.w...5..WA.xNW.|
00000020  0c d9 ef 54 4c a4 4b 6e 2b 0c 40 d6 74 f1 44 1e  |...TL.Kn+.@.t.D.|
00000030  76 3a 37 48 22 77 66 82 9b ed a0 68 9a 0f 84 f1  |v:7H"wf....h....|
00000040  d6 03 14 a1 2d 00 5c 1d 61 84 41 45 a6 78 30 e8  |....-.\.a.AE.x0.|
00000050  f5 91 9b e2 27 82 39 db 7d c8 12 a4 d1 94 40 d5  |....'.9.}.....@.|
00000060  ed de 91 ac 74 34 6c 55 e2 fa 37 73 9b cf 9a 3b  |....t4lU..7s...;|
00000070  fa e1 ff fc 76                                   |....v|
```

### Moby-Dick

Plaintext:

```text
Call me Ishmael. Some years ago, never mind how long precisely, having little or no money in my purse, and nothing particular to interest me on shore, I thought I would sail about a little and see the watery part of the world.
```

Statistics: 226 plaintext bytes, 226 ciphertext bytes, 1.000x size ratio, 156 distinct ciphertext byte values, 7.141 bits/byte Shannon entropy.

```text
00000000  89 bf e5 eb bb 3b 52 b0 44 69 46 51 ad e6 57 48  |.....;R.DiFQ..WH|
00000010  93 c1 c6 cd bb d6 1a f9 c3 98 04 90 95 5f 08 60  |............._.`|
00000020  ea 96 53 ed 5f 10 cd ac c6 ab 8f 42 a0 59 b3 ef  |..S._......B.Y..|
00000030  e8 50 aa ae 2e f5 15 51 41 24 97 e1 82 63 12 9f  |.P.....QA$...c..|
00000040  9d 16 d2 b7 54 da be 1a dd f7 fd 88 06 fc 29 c6  |....T.........).|
00000050  c5 25 ef db 53 58 04 fb ce 18 63 80 e0 61 8d 6e  |.%..SX....c..a.n|
00000060  fc ca f0 66 fb 5d 3f b3 df d1 96 bf 3e 22 11 31  |...f.]?.....>".1|
00000070  ed 14 9d 94 d9 f4 d5 9f 8d ba 1b f2 f6 15 9e 5b  |...............[|
00000080  39 db 3c 62 21 f2 fa 53 8c 49 81 86 ec 82 56 c0  |9.<b!..S.I....V.|
00000090  ec c6 60 0c a5 c4 5a a6 06 67 eb c1 fa c1 ea 42  |..`...Z..g.....B|
000000a0  5f 4f b6 8e b5 08 47 a0 91 c1 cf b5 c7 1b a4 9d  |_O....G.........|
000000b0  a0 51 47 f1 40 50 12 2c 4d d4 e9 c0 3b 72 f9 5e  |.QG.@P.,M...;r.^|
000000c0  51 d1 c9 42 a8 7a 11 58 70 87 38 a5 d6 a2 2f 60  |Q..B.z.Xp.8.../`|
000000d0  e6 ec 03 16 72 47 b4 2f 3d 55 9b 6a 50 9f 24 c3  |....rG./=U.jP.$.|
000000e0  21 e5                                            |!.|
```

## `operations_example`

The same 117-byte *Pride and Prejudice* excerpt is encrypted in each mode. The larger byte counts in 16-bit and 64-bit modes include packed container padding.

### 8-bit container mode

Statistics: 117 plaintext bytes, 117 ciphertext bytes, 1.000x size ratio, 86 distinct ciphertext byte values, 6.315 bits/byte Shannon entropy.

```text
0000  4e 5f 24 0d a5 71 3b 43 63 9f 0c d6 c3 ef 8d 7f
0010  5f 79 11 fa b1 ad 85 e1 d1 12 0d 97 0a b9 10 23
0020  ce 8b bb 16 04 11 cc 58 3b 07 9f 10 c3 19 2e 5e
0030  b6 f1 c0 79 2c 1b 00 62 96 ce cf db 7a 97 c2 ce
0040  53 da 63 68 a7 b6 91 0b e5 c9 2b 12 be d0 de cf
0050  5f be d3 53 b9 4d 79 89 bb 80 f7 48 b1 34 db 36
0060  ac 51 17 c2 25 76 a2 1d b6 ac 17 23 a8 da 6e 03
0070  16 4c 54 04 e9
```

### 16-bit container mode

Statistics: 117 plaintext bytes, 118 ciphertext bytes, 1.009x size ratio, 93 distinct ciphertext byte values, 6.440 bits/byte Shannon entropy.

```text
0000  ab 8d bc 0f 61 c3 35 c9 ba fb 40 c8 d9 cb 4c 05
0010  0f 7d 3a 50 9e c0 f2 e6 f6 3d 92 98 48 d8 ce ce
0020  a9 73 13 d3 f3 02 05 4a 55 5e 8b 5a 64 43 07 ba
0030  d2 d4 22 bd b7 a7 b7 f2 6e b8 40 99 d3 d7 e7 46
0040  8a 7c 52 5b 3a d2 1b 40 ac e6 42 32 df 51 32 09
0050  22 6e ff c1 e8 db 7b 6e 0b 21 8e 5b 49 3d 68 5f
0060  f8 b0 d5 92 de 66 81 2c a7 59 5a 3f a7 0c da 39
0070  64 b8 f0 a4 99 e5
```

### 64-bit container mode

Statistics: 117 plaintext bytes, 120 ciphertext bytes, 1.026x size ratio, 86 distinct ciphertext byte values, 6.315 bits/byte Shannon entropy.

```text
0000  8b cc 39 03 f1 7c 25 33 97 aa 94 8f 4f 09 b1 6f
0010  c4 92 1e 68 40 b6 62 62 38 2a 96 6a aa e0 3d d2
0020  91 34 5b 10 6c 89 b5 72 7b c3 9e 7a 10 7f 20 45
0030  3a 8f 7f 23 40 55 99 00 7c db 4f 3d 29 08 10 5e
0040  2c 00 3d 76 92 c0 91 6f 4f 21 42 0f 9e fd e1 02
0050  21 fa bf 31 38 24 ef 95 33 c8 fe 7e cd c3 0c c4
0060  ca 0e 0d ca 16 6c 8a 3a b5 74 fa dc 85 39 1e fb
0070  01 ad 02 40 5e db ea 0c
```