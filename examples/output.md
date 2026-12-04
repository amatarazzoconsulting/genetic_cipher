# Example Output Snapshots

Captured from [usage.cpp](usage.cpp) and [operations.cpp](operations.cpp). Each example uses the fixed demonstration values `PASSWORD` and `ELECTRONIC-PASSWORD-DEMO`; they are public test values, not secrets. With these fixed inputs and settings, the current implementation produces deterministic output. The low-bit sample's separate output is in [low_bits_plus_expansion.md](low_bits_plus_expansion.md#runnable-companion-and-captured-output).

Distinct-byte counts and Shannon entropy are descriptive statistics for each short ciphertext sample, not security metrics. See the [security assessment](../SECURITY_ASSESSMENT.md).

## `usage_example`

### Alice's Adventures in Wonderland

Plaintext:

```text
Alice was beginning to get very tired of sitting by her sister on the bank, and of having nothing to do: once or twice she had peeped into the book her sister was reading, but it had no pictures or conversations in it.
```

Statistics: 218 plaintext bytes, 218 ciphertext bytes, 1.000x size ratio, 143 distinct ciphertext byte values, 6.989 bits/byte Shannon entropy.

```text
00000000  b3 e5 63 61 f7 94 f4 cd e8 bb fb d6 09 a0 b5 f2  |..ca............|
00000010  bd 04 fc cf 60 05 e4 5a 34 47 c0 20 b4 ae 56 ce  |....`..Z4G. ..V.|
00000020  67 1d 48 01 af ed 0d 94 1b 3f f9 2f 12 3b b0 18  |g.H......?./.;..|
00000030  de 4b ad 95 77 dc eb a1 1b f0 1b 44 98 58 21 3b  |.K..w......D.X!;|
00000040  9d f4 7f 68 54 3e d2 87 75 b1 a3 1c f3 28 90 a4  |...hT>..u....(..|
00000050  e5 73 8e 03 9d aa 7d 03 f7 81 0f b4 0a 25 a3 6a  |.s....}......%.j|
00000060  3a ad 48 b1 d9 97 b9 9e f8 0a 9f 5c bf d8 d2 c9  |:.H........\....|
00000070  67 a9 67 b3 f7 7d f5 20 70 e5 ba a3 e6 b4 86 5c  |g.g..}. p......\|
00000080  a3 05 cf 71 45 4d 6c dc 89 02 43 eb dd 3e f7 52  |...qEMl...C..>.R|
00000090  05 03 c0 4f 6b a6 ba 64 fe a9 51 aa 1b af 2e d0  |...Ok..d..Q.....|
000000a0  39 dc 4f ec 93 45 94 3a f1 b8 2f bf b9 e5 42 4f  |9.O..E.:../...BO|
000000b0  8d 1d 6e 7b 0d 48 88 ae c2 47 ee 5d ee 0d ab ee  |..n{.H...G.]....|
000000c0  13 86 fe 13 5b 3b 19 88 a4 4b dd 8f bf 2f a2 05  |....[;...K.../..|
000000d0  ab 14 e6 99 7e 90 d1 e4 3a b6                    |....~...:.|
```

### Pride and Prejudice

Plaintext:

```text
It is a truth universally acknowledged, that a single man in possession of a good fortune, must be in want of a wife.
```

Statistics: 117 plaintext bytes, 117 ciphertext bytes, 1.000x size ratio, 93 distinct ciphertext byte values, 6.447 bits/byte Shannon entropy.

```text
00000000  77 f2 44 e3 55 3d ac ef 82 ac a4 48 44 03 51 64  |w.D.U=.....HD.Qd|
00000010  29 eb d3 b7 08 45 eb c3 8f e7 bf 7c 51 31 20 6f  |)....E.....|Q1 o|
00000020  7c 84 da 4b 07 43 13 ec d7 8d cc 27 8b 18 ac ec  ||..K.C.....'....|
00000030  01 8f 4a ff 53 c5 ab c2 72 6b 33 d1 de 23 2f de  |..J.S...rk3..#/.|
00000040  e5 90 b6 38 91 9c d9 35 9f ef 57 f4 46 07 6e 3f  |...8...5..W.F.n?|
00000050  a9 1e 97 dd 42 de 04 f2 20 ab 74 2b d4 08 70 f4  |....B.... .t+..p.|
00000060  80 94 cd 0e 99 db 7f c8 8d 09 cb a7 94 a7 dd d3  |................|
00000070  2b 88 7b 43 5f                                   |+.{C_|
```

### Moby-Dick

Plaintext:

```text
Call me Ishmael. Some years ago, never mind how long precisely, having little or no money in my purse, and nothing particular to interest me on shore, I thought I would sail about a little and see the watery part of the world.
```

Statistics: 226 plaintext bytes, 226 ciphertext bytes, 1.000x size ratio, 145 distinct ciphertext byte values, 6.998 bits/byte Shannon entropy.

```text
00000000  d7 f2 54 43 1f d7 4b bb d6 82 56 2f 02 08 75 31  |..TC..K...V/..u1|
00000010  77 3c 4a c0 d6 45 d4 85 5d e8 9b 07 0e 57 67 7c  |w<J..E..]....Wg||
00000020  17 d0 66 42 df 1c 75 5f 61 66 39 ba aa 3d 2c fc  |..fB..u_af9..=,.|
00000030  66 8d c9 d1 e5 2b fa 7f 50 df 41 38 92 df 16 ef  |f....+..P.A8....|
00000040  6f 73 ce aa eb 28 45 f3 7b 60 55 fe d5 0e dc 79  |os...(E.{`U....y|
00000050  90 5c 77 ed fe d7 f6 35 26 18 a3 28 02 ca eb 68  |.\w....5&..(...h|
00000060  a9 bc 4e d2 52 d3 ef ff 06 45 3c b1 6a 86 b1 5c  |..N.R....E<.j..\|
00000070  93 2f 27 6b 6b bc 22 41 0c 2b 2f 45 8e 94 13 f3  |./'kk."A.+/E....|
00000080  4b 21 7c 2f 67 33 3a fc 64 9c 4a 11 53 b5 1a 18  |K!|/g3:.d.J.S...|
00000090  67 f2 9e 3e 24 96 43 69 d1 11 41 ea 6c be 12 62  |g..>$.Ci..A.l..b|
000000a0  cd 7f ad 76 b2 f2 db 6c 93 69 2e 85 4e 9f 12 5b  |...v...l.i..N..[|
000000b0  e5 96 75 7a 53 ec b7 2b 1e 29 cd 79 48 40 b0 2c  |..uzS..+.).yH@.,|
000000c0  9e 96 d6 13 f7 b4 b3 d7 4e 26 3e 93 c0 c3 bb 78  |........N&>....x|
000000d0  a5 77 72 24 62 c0 96 d4 30 6d 93 96 14 28 93 6b  |.wr$b...0m...(.k|
000000e0  63 62                                            |cb|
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