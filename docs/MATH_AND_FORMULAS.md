# Sinha v1.1.0 -- Mathematical Specification & Formulas

This document provides a detailed mathematical reference for every cryptographic primitive, key-derivation routine, authenticated encryption mode, hash/MAC construction, rolling hash, and error-correcting code implemented in the `sinha` package.

> **සිංහල පැහැදිලි කිරීම (Sinhala Guide):** සරල සිංහලෙන් Basic සහ Advanced ගණිතය සඳහා [docs/MATH_AND_FORMULAS_SI.md](MATH_AND_FORMULAS_SI.md) බලන්න.

> **Research disclaimer:** These constructions are custom experimental designs and have not received independent third-party cryptanalysis. Do not use them to protect real-world secrets.

---

## Table of Contents

1. [Core Finite Field: $\text{GF}(2^8)$](#1-core-finite-field-textgf28)
2. [S-box, Cauchy MDS Matrix, and `SinhaPerm`](#2-s-box-cauchy-mds-matrix-and-sinhaperm)
3. [Sponge Construction (`xof`) and Domain Separation](#3-sponge-construction-xof-and-domain-separation)
4. [Memory-Hard KDF (`ROMix`) and Password Entropy](#4-memory-hard-kdf-romix-and-password-entropy)
5. [Authenticated Encryption (`encrypt` / `decrypt`)](#5-authenticated-encryption-encrypt--decrypt)
6. [Hashing, MAC, and Fingerprint (`SinhaHash`)](#6-hashing-mac-and-fingerprint-sinhahash)
7. [Universal Polynomial Rolling Hash (`SinhaRoll`)](#7-universal-polynomial-rolling-hash-sinharoll)
8. [Sinhala 6-bit Encoding & $\text{GF}(2^6)$ Error Correction (`SinhaCheck`)](#8-sinhala-6-bit-encoding--textgf26-error-correction-sinhacheck)

---

## 1. Core Finite Field: $\text{GF}(2^8)$

Implemented in [sinha/core/gf.py](../sinha/core/gf.py).

Byte arithmetic operates in $\text{GF}(2^8) \cong \mathbb{F}_2[x] / (m(x))$ using the irreducible polynomial:

$$m(x) = x^8 + x^4 + x^3 + x^2 + 1 \quad (\text{hexadecimal } \texttt{0x11D})$$

Using generator $\alpha = x$ (`0x02`), the package precomputes discrete logarithm and exponentiation tables:

$$\text{EXP}[i] = \alpha^i \pmod{m(x)} \quad (0 \le i < 510), \qquad \text{LOG}[\text{EXP}[i]] = i \quad (0 \le i < 255)$$

- **Multiplication (`gmul`):**

$$a \odot b = \begin{cases} 0 & \text{if } a = 0 \text{ or } b = 0, \\ \text{EXP}[\text{LOG}[a] + \text{LOG}[b]] & \text{otherwise.} \end{cases}$$

- **Multiplicative Inverse (`ginv`):** Since $|\text{GF}(2^8)^\times| = 255$:

$$\text{ginv}(a) = a^{-1} = a^{254} = \begin{cases} 0 & \text{if } a = 0, \\ \text{EXP}[255 - \text{LOG}[a]] & \text{otherwise.} \end{cases}$$

---

## 2. S-box, Cauchy MDS Matrix, and `SinhaPerm`

Implemented in [sinha/core/permutation.py](../sinha/core/permutation.py).

### 2.1 S-box ($S : \{0,\dots,255\} \to \{0,\dots,255\}$)

The 8-bit S-box composes $\text{GF}(2^8)$ inversion with an affine transformation over $\mathbb{F}_2^8$:

$$S(x) = \big(A \cdot \text{ginv}(x)\big) \oplus c$$

where $c = \texttt{0x9D}$ and row $i \in \{0,\dots,7\}$ of the binary matrix $A \in \mathbb{F}_2^{8 \times 8}$ is the left bit-rotation of $\texttt{0xCB}$ by $i$ bits:

$$S(x)_i = \text{parity}\big(\text{rotl}_8(\texttt{0xCB}, i) \mathbin{\&} \text{ginv}(x)\big) \oplus c_i$$

Verified structural properties:
- Bijective permutation of $\{0,\dots,255\}$ with $0$ fixed points ($S(x) \ne x$) and $0$ complement fixed points ($S(x) \ne x \oplus \texttt{0xFF}$).
- **Differential Uniformity:** $\text{DU} = \max_{a \ne 0, b} \#\{x : S(x \oplus a) \oplus S(x) = b\} = 4$ (optimal for Nyberg-style inverse S-boxes).
- **Nonlinearity:** $\text{NL} = 128 - \frac{1}{2}\max_{a \ne 0, \omega} |W_S(a, \omega)| = 112$.
- **Algebraic Degree:** $\deg(S) = 7$.

### 2.2 Cauchy MDS Matrix ($8 \times 8$)

The linear mixing layer uses an $8 \times 8$ Cauchy matrix over $\text{GF}(2^8)$ with $x_i = i$ and $y_j = 8 + j$ ($i, j \in \{0,\dots,7\}$):

$$M_{i,j} = \frac{1}{x_i \oplus y_j} = \text{ginv}\big(i \oplus (8 + j)\big)$$

Because $x_i$ and $y_j$ are 16 distinct elements in $\text{GF}(2^8)$, every square submatrix of $M$ is invertible, giving the **optimal MDS branch number**:

$$\mathcal{B}(M) = \min_{v \ne 0} \big(\text{wt}_B(v) + \text{wt}_B(M \cdot v)\big) = 8 + 1 = 9$$

### 2.3 T-Tables and Round Constants

To evaluate SubBytes + MixColumns in one lookup per byte, eight 64-bit T-tables ($r \in \{0,\dots,7\}$, $x \in \{0,\dots,255\}$) are precomputed:

$$T_r[x] = \bigoplus_{i=0}^{7} \big((M_{i,r} \odot S[x]) \ll 8i\big)$$

For each round $r \in \{0,\dots,11\}$ (`ROUNDS = 12`) and column $c \in \{0,\dots,7\}$, the 64-bit round constant is:

$$RC[r][c] = \bigoplus_{i=0}^{7} \Big(S\big[(67r + 31i + 8c + 1) \bmod 256\big] \oplus \text{EXP}\big[(64r + 8c + i) \bmod 255\big]\Big) \ll 8i$$

### 2.4 512-bit Wide-Trail SPN (`perm`)

The 64-byte state is packed in little-endian order as eight 64-bit columns $(c_0, c_1, \dots, c_7)$ (`<8Q`), where byte $8c + r$ sits at column $c$, row $r$. One round transforms the columns by shifting row $r$ left by $r$ columns and applying $T_r$ and $RC[\text{round}]$:

$$c'_{j} = \left(\bigoplus_{r=0}^{7} T_r\!\left[\big(c_{(j + r) \bmod 8} \gg 8r\big) \mathbin{\&} \texttt{0xFF}\right]\right) \oplus RC[\text{round}][j], \qquad j \in \{0,\dots,7\}$$

By the wide-trail strategy with MDS branch number $9$, any differential or linear trail across $4$ consecutive rounds activates at least $9 \times 9 = 81$ S-boxes.

---

## 3. Sponge Construction (`xof`) and Domain Separation

Implemented in [sinha/core/sponge.py](../sinha/core/sponge.py) with constants in [sinha/core/constants.py](../sinha/core/constants.py).

- **State size:** $b = 512$ bits ($64$ bytes)
- **Rate:** $r = 128$ bits (`RATE = 16` bytes)
- **Capacity:** $c = b - r = 384$ bits ($48$ bytes), providing $c/2 = 192$-bit generic sponge security against collision/indifferentiability attacks up to $2^{192}$ permutation calls.

### 3.1 Initialization, Padding, Absorption, Squeezing

1. **Initialization:** Create zeroed 64-byte state $S$:
   $$S[48:56] = \texttt{b"SINHA-v2"}, \qquad S[56] = \text{domain}, \qquad S[57] = \text{RATE} \; (= 16)$$
   Apply $S \leftarrow \text{perm}(S)$.
2. **Padding ($\text{pad10}^*$):**
   $$\text{pad}(M) = M \parallel \texttt{0x80} \parallel \texttt{0x00}^k, \quad k = (-|M| - 1) \bmod 16$$
3. **Absorb:** Split $\text{pad}(M)$ into 16-byte blocks $B_0, B_1, \dots, B_{t-1}$. For each block:
   $$S[0:16] \leftarrow S[0:16] \oplus B_i, \qquad S \leftarrow \text{perm}(S)$$
4. **Squeeze:** While output length $< \text{outlen}$:
   $$\text{out} \leftarrow \text{out} \parallel S[0:16], \qquad S \leftarrow \text{perm}(S)$$
   Return $\text{out}[0:\text{outlen}]$.

### 3.2 Sponge Domain Table

| Domain ID | Constant / Site | Purpose |
| :---: | :--- | :--- |
| `4` | `generate_key`, `_parse_key` | 1-byte checksum for 32-byte keys |
| `5` | `derive_key` | ROMix initial 512-bit seed |
| `6` | `derive_key` | ROMix final 256-bit key extraction |
| `7` | `_secret` | Dual-mode combiner: `xof(kdf_key \|\| keyfile, 32, 7)` |
| `8` | `DOM_HASH` (`SinhaHash`, `sinha_hash`) | Cryptographic sponge hash |
| `9` | `DOM_MAC` (`sinha_mac`) | Keyed message authentication code |
| `10` | `DOM_ROLL` (`SinhaRoll`) | Universal polynomial base derivation |

---

## 4. Memory-Hard KDF (`ROMix`) and Password Entropy

Implemented in [sinha/kdf/romix.py](../sinha/kdf/romix.py) and [sinha/kdf/passwords.py](../sinha/kdf/passwords.py).

### 4.1 ROMix over `SinhaPerm` (`derive_key`)

Given `password` (bytes $P$), `salt` ($S$), $\text{logn} \in [20, 22]$ (or $\ge 8$ with `unsafe_low_cost=True` for tests), and $\text{passes} \in [1, 8]$:

1. Let $N = 2^{\text{logn}}$ blocks of $64$ bytes each (`MIN_LOGN = 20` $\Rightarrow 2^{20} \times 64\text{ B} = 64\text{ MiB}$; `MAX_LOGN = 22` $\Rightarrow 256\text{ MiB}$).
2. **Initial state:**
   $$\text{seed} = \text{xof}\big(\text{uint32\_be}(|P|) \parallel P \parallel S \parallel [\text{logn}, \text{passes}],\; 64,\; 5\big)$$
   Unpack `<8Q` into columns $X$.
3. **For each pass** $p = 1, \dots, \text{passes}$:
   - **Sequential fill ($N$ steps):**
     $$V[i] = X, \qquad X \leftarrow \text{perm}(X) \qquad (i = 0, \dots, N-1)$$
   - **Data-dependent random lookup ($N$ steps):**
     $$\text{idx} = X[0] \mathbin{\&} (N - 1), \qquad X \leftarrow \text{perm}\big(X \oplus V[\text{idx}]\big)$$
4. **Final 256-bit derived key:**
   $$K_{\text{kdf}} = \text{xof}\big(\text{pack}_{<8Q}(X) \parallel S,\; 32,\; 6\big)$$

### 4.2 Passphrase & Heuristic Entropy Estimation

- **Pronounceable passphrases (`generate_passphrase`):** Uses $16$ consonants (`bdghjklmnprstvyz`) $\times$ $5$ vowels (`aeiou`) $= 80$ syllables. Each uniformly chosen syllable contributes:
  $$H_{\text{syl}} = \log_2(80) \approx 6.3219 \text{ bits}$$
  Number of syllables for target $B$ bits: $n = \lceil B / \log_2(80) \rceil$ (default $B = 128 \Rightarrow n = 21$ syllables $\approx 132.8$ bits).
- **Entropy estimator (`estimate_entropy`):**
  - If the password matches the pronounceable syllable structure with $d$ distinct out of $k$ syllables:
    $$H = d \cdot \log_2(80) + 0.5 \cdot (k - d)$$
  - Otherwise, strips common dictionary substrings after leetspeak normalization (`013457@$!` $\to$ `oleastasi`, $+7$ bits per matched word), computes character pool size $P$ (`+26` lowercase ASCII, `+26` uppercase ASCII, `+10` ASCII digits, `+33` ASCII symbols, `+64` non-ASCII characters), sets $\text{base} = \log_2(\max(P, 2))$, and sums per-character contributions ($0.3$ for immediate repeats, $1.5$ for sequential/keyboard-adjacent characters, $0.5 \cdot \text{base}$ for previously seen characters, $\text{base}$ otherwise).
  - Enforces $H \ge \text{MIN\_BITS} = 64$ when encrypting in password-only mode unless `allow_weak=True`.
- **Expected crack time (`crack_time`):**
  $$t_{\text{sec}} = \frac{2^{\max(\text{bits} - 1,\; 0)}}{\text{guesses\_per\_sec}}$$

---

## 5. Authenticated Encryption (`encrypt` / `decrypt`)

Implemented in [sinha/cipher/aead.py](../sinha/cipher/aead.py) and [sinha/cipher/api.py](../sinha/cipher/api.py).

### 5.1 Secret Key Derivation (`_secret`) and Associated Data (`_ad`)

Let $\text{mode} = \mathbb{1}[\text{password} \ne \text{None}] + 2 \cdot \mathbb{1}[\text{key} \ne \text{None}] \in \{1, 2, 3\}$:

$$K = \begin{cases} K_{\text{file}} & \text{mode} = 2 \text{ (key only)}, \\ K_{\text{kdf}} & \text{mode} = 1 \text{ (password only)}, \\ \text{xof}(K_{\text{kdf}} \parallel K_{\text{file}},\; 32,\; 7) & \text{mode} = 3 \text{ (dual mode)}. \end{cases}$$

Associated data binds the protocol label, mode, KDF cost parameters, salt, and nonce:

$$\text{AD} = \texttt{b"SINHA3.1"} \parallel \text{bytes}([\text{mode}, \text{cost\_log}, \text{cost\_passes}]) \parallel \text{salt}(16) \parallel \text{nonce}(16)$$

where $(\text{cost\_log}, \text{cost\_passes}) = (\text{logn}, \text{passes})$ if password is used, else $(0, 0)$.

### 5.2 Padme Length Bucketing (`_padme`, `_payload_len`)

To reduce plaintext-length leakage while guaranteeing exact 3-byte divisibility for Sinhala 6-bit encoding:

- For length $L \ge 2$, let $e = \lfloor \log_2 L \rfloor$ (`L.bit_length() - 1`), $s = \lfloor \log_2 e \rfloor + 1$ (`e.bit_length()`), and $\text{mask} = 2^{e - s} - 1$:
  $$\text{padme}(L) = (L + \text{mask}) \mathbin{\&} \neg\text{mask}$$
- For plaintext length $m$:
  $$P' = \max\big(64,\; \text{padme}(4 + m)\big), \qquad P = P' + (-P' \bmod 3)$$
- Padded plaintext payload:
  $$\text{payload} = \text{uint32\_be}(m) \parallel \text{pt} \parallel \texttt{0x00}^{P - 4 - m}$$

### 5.3 Duplex AEAD Wrap (`_wrap`)

Given 32-byte key $K$, 16-byte nonce $N$, associated data $\text{AD}$, and payload $M$:

1. **Keyed Initialization:**
   $$S = N \parallel K \parallel \texttt{b"SINHA-WRAP-v2\textbackslash x00\textbackslash x00\textbackslash x00"}, \qquad S \leftarrow \text{perm}(S), \qquad S[32:64] \leftarrow S[32:64] \oplus K$$
2. **AD Absorption:** Pad $\text{AD}' = \text{AD} \parallel \texttt{0x80} \parallel \texttt{0x00}^*$ to 16-byte blocks $A_0, \dots, A_{u-1}$:
   $$S[0:16] \leftarrow S[0:16] \oplus A_i, \qquad S \leftarrow \text{perm}(S)$$
3. **Domain Separation:**
   $$S[63] \leftarrow S[63] \oplus 1$$
4. **Full 16-byte Payload Blocks ($M_0, \dots, M_{v-1}$):**
   - Encryption: $C_i = M_i \oplus S[0:16]$, $S[0:16] \leftarrow C_i$, $S \leftarrow \text{perm}(S)$.
   - Decryption: $M_i = C_i \oplus S[0:16]$, $S[0:16] \leftarrow C_i$, $S \leftarrow \text{perm}(S)$.
5. **Final Partial Tail Block ($0 \le t < 16$ bytes):**
   - Encryption: $C_{\text{tail}} = M_{\text{tail}} \oplus S[0:t]$, $S[0:t] \leftarrow C_{\text{tail}}$, $S[t] \leftarrow S[t] \oplus \texttt{0x80}$.
   - Decryption: $M_{\text{tail}} = C_{\text{tail}} \oplus S[0:t]$, $S[0:t] \leftarrow C_{\text{tail}}$, $S[t] \leftarrow S[t] \oplus \texttt{0x80}$.
6. **Finalization & 128-bit Tag:**
   $$S[16:48] \leftarrow S[16:48] \oplus K, \qquad S \leftarrow \text{perm}(S), \qquad T = S[48:64] \oplus K[16:32]$$

### 5.4 Wire Format

$$\text{wire} = \text{salt}(16) \parallel \text{nonce}(16) \parallel C(P) \parallel T(16)$$

Because $|\text{salt}| + |\text{nonce}| + |T| = 48 \equiv 0 \pmod 3$ and $P \equiv 0 \pmod 3$, $|\text{wire}| = 48 + P$ is always divisible by $3$ and encodes losslessly into $4 \cdot (48 + P) / 3$ Sinhala letters. Decryption checks `_ct_eq(T, T')` in constant time, verifies $4 + m \le P$, verifies all padding bytes $M[4+m:]$ are `0x00`, and verifies $|\text{wire}| = 48 + \text{payload\_len}(m)$.

---

## 6. Hashing, MAC, and Fingerprint (`SinhaHash`)

Implemented in [sinha/hashing/sponge_hash.py](../sinha/hashing/sponge_hash.py).

- **Input Normalization:** Strings are normalized to Unicode **NFC** (`unicodedata.normalize("NFC", s)`) and UTF-8 encoded by default (`normalize=True`), ensuring canonically equivalent strings hash identically.
- **Streaming Hash (`SinhaHash` / `sinha_hash`):**
  - Uses the 512-bit sponge with `domain = DOM_HASH = 8` and `RATE = 16`.
  - `update(data)` absorbs complete 16-byte blocks incrementally; `digest(nbytes)` copies the state, applies `0x80 00*` padding to the buffered remainder, and squeezes `nbytes` (default `32` bytes = 256 bits).
  - `letters(n=43)` squeezes $3 \lceil n / 4 \rceil$ bytes (`33` bytes for $n = 43$), encodes into Sinhala letters, and slices to $n$ letters ($43 \times 6 = 258$ bits).
- **Fingerprint (`fingerprint`):** Truncated hash `sinha_hash(data, letters=8)` ($48$ bits, for human comparison; not collision-resistant).
- **Keyed MAC (`sinha_mac`, `mac_verify`):**
  $$\text{MAC}(K, M) = \text{SinhaHash}\big(\text{uint32\_be}(|K|) \parallel K,\; \text{domain}=9,\; \text{normalize}=\text{False}\big).\text{update}(M).\text{letters}(22)$$
  Length-prefixing $|K|$ prevents key-message boundary ambiguity; `mac_verify` compares the resulting $22$-letter ($132$-bit) tag in constant time via bitwise `ord(a) ^ ord(b)` accumulation.

---

## 7. Universal Polynomial Rolling Hash (`SinhaRoll`)

Implemented in [sinha/hashing/rolling.py](../sinha/hashing/rolling.py). Not cryptographic.

- **Prime Modulus:** Mersenne prime $P_{61} = 2^{61} - 1$.
- **Random Base:** Derived from a 16-byte random or explicit seed:
  $$b = \big(\text{uint64\_be}(\text{xof}(\text{seed}, 8, 10)) \bmod (P_{61} - 1024)\big) + 512 \in [512,\; P_{61} - 513]$$
- **Polynomial Hash (`hash`):** Map each character/byte to $v_i = \text{ord}(s_i) + 1$ (after NFC normalization for strings) so leading zeros affect the hash:
  $$H_b(s) = \left(\sum_{i=0}^{n-1} v_i \cdot b^{n - 1 - i}\right) \bmod P_{61}$$
  For equal-length strings $s \ne t$ of length $n$ and uniform $b \in [512, P_{61} - 513]$, the collision probability satisfies:
  $$\Pr[H_b(s) = H_b(t)] \le \frac{n - 1}{P_{61} - 1024} \approx \frac{n - 1}{P_{61}}$$
- **Fibonacci Bucket Mapping (`bucket_of`):** Maps hash $h \in [0, P_{61})$ to $m$ buckets using 64-bit Knuth/Fibonacci hashing (`_A64 = 0x9E3779B97F4A7C15` $\approx \lfloor 2^{64}/\varphi \rfloor$):
  $$x = (h \cdot \texttt{0x9E3779B97F4A7C15}) \mathbin{\&} (2^{64} - 1), \qquad \text{bucket}(h, m) = \left\lfloor \frac{x \cdot m}{2^{64}} \right\rfloor$$
- **Rabin-Karp Search (`find_all`):** Operates on raw code points ($\text{ord}(c) + 1$, without NFC normalization), precomputes $b^{m-1} \bmod P_{61}$, and rolls the window hash in $O(1)$ per step:
  $$H_{\text{win}}(i+1) = \Big(\big(H_{\text{win}}(i) - t_i \cdot b^{m-1}\big) \cdot b + t_{i+m}\Big) \bmod P_{61}$$
  followed by exact slice equality verification on hash matches.

---

## 8. Sinhala 6-bit Encoding & $\text{GF}(2^6)$ Error Correction (`SinhaCheck`)

Implemented in [sinha/encoding/codec.py](../sinha/encoding/codec.py) and [sinha/encoding/checks.py](../sinha/encoding/checks.py).

### 8.1 64-Letter Sinhala Codec

`ALPHABET` consists of $64$ distinct Sinhala code points: Unicode category `"Lo"` in `U+0D85..U+0DC6` plus Sinhala lith digits `U+0DE6..U+0DEA`. Every $3$ bytes ($24$ bits, big-endian integer $V$) maps bijectively to $4$ Sinhala symbols ($6$ bits each):

$$(s_0, s_1, s_2, s_3) = \big((V \gg 18) \mathbin{\&} 63,\; (V \gg 12) \mathbin{\&} 63,\; (V \gg 6) \mathbin{\&} 63,\; V \mathbin{\&} 63\big)$$

`generate_key()` generates $K \leftarrow \{0,1\}^{256}$, computes checksum $c = \text{xof}(K, 1, 4)$, and encodes $K \parallel c$ ($33$ bytes $\to 44$ Sinhala letters).

### 8.2 Single-Error-Correcting / Double-Error-Detecting Code (`SinhaCheck`)

Operates over $\text{GF}(2^6) \cong \mathbb{F}_2[x] / (x^6 + x + 1)$ (`0x43`) with generator $\alpha = x$ of multiplicative order $63$.

For data symbols $d_0, d_1, \dots, d_{k-1} \in \{0,\dots,63\}$ ($1 \le k \le 63$), two check symbols $(p_0, p_1)$ are computed:

$$p_0 = \bigoplus_{i=0}^{k-1} d_i, \qquad p_1 = \bigoplus_{i=0}^{k-1} (\alpha^i \odot d_i)$$

Given received symbols $(d'_0, \dots, d'_{k-1}, r_0, r_1)$, recompute $(p'_0, p'_1)$ over $d'$ and form the syndromes:

$$S_0 = p'_0 \oplus r_0, \qquad S_1 = p'_1 \oplus r_1$$

- **$S_0 = 0 \text{ and } S_1 = 0$:** No detected error (`ok`).
- **$S_0 \ne 0 \text{ and } S_1 = 0$:** Single error in check symbol `check0`; fix $r_0 \leftarrow r_0 \oplus S_0$.
- **$S_0 = 0 \text{ and } S_1 \ne 0$:** Single error in check symbol `check1`; fix $r_1 \leftarrow r_1 \oplus S_1$.
- **$S_0 \ne 0 \text{ and } S_1 \ne 0$:** A single data error $e = S_0$ at position $i$ yields $S_1 = \alpha^i \odot e$, so the unique index modulo $63$ is:
  $$i = \big(\text{LOG}_6[S_1] - \text{LOG}_6[S_0]\big) \bmod 63$$
  If $i < k$, correct $d'_i \leftarrow d'_i \oplus S_0$; if $i \ge k$, at least two errors occurred (`uncorrectable`).
