# Sinha v1.1.0 -- සරල සිංහලෙන් ගණිතය සහ සූත්‍ර (Basic සිට Advanced දක්වා)

මෙම ලේඛනය `sinha` package එක ඇතුළේ Encrypt, Decrypt, Hash, MAC, KDF, Rolling Hash සහ Error Correction වැඩ කරන **සරල තර්කය (Basic)** සහ **උසස් ගණිතමය සූත්‍ර (High/Advanced Math)** ඕනෑම කෙනෙකුට පහසුවෙන් තේරෙන විදියට පැහැදිලි කරයි.

> **ආරක්ෂක දැනුම්දීම:** මෙය පර්යේෂණාත්මක (experimental) නිර්මාණයකි. තුන්වන පාර්ශවීය cryptanalysis පරීක්ෂා සිදු කර නොමැති නිසා සැබෑ රහස්‍ය දත්ත (production secrets) ආරක්ෂා කිරීමට AES-256-GCM / ChaCha20-Poly1305 සහ Argon2id භාවිතා කරන්න.

---

## පටුන

1. [මූලික ගණිත සංකල්ප (Basic Building Blocks)](#1-මූලික-ගණිත-සංකල්ප-basic-building-blocks)
2. [$\text{GF}(2^8)$ Finite Field ගණිතය](#2-textgf28-finite-field-ගණිතය)
3. [S-box, Cauchy MDS Matrix සහ `SinhaPerm` (512-bit SPN)](#3-s-box-cauchy-mds-matrix-සහ-sinhaperm-512-bit-spn)
4. [Sponge (`xof`) සහ Domain Separation](#4-sponge-xof-සහ-domain-separation)
5. [Memory-Hard KDF (`ROMix`) සහ Password ශක්තිය](#5-memory-hard-kdf-romix-සහ-password-ශක්තිය)
6. [Encrypt සහ Decrypt (Duplex AEAD & Padme)](#6-encrypt-සහ-decrypt-duplex-aead--padme)
7. [Hash, MAC සහ Fingerprint (`SinhaHash`)](#7-hash-mac-සහ-fingerprint-sinhahash)
8. [Rolling Hash (`SinhaRoll` - Non-Cryptographic)](#8-rolling-hash-sinharoll---non-cryptographic)
9. [සිංහල අකුරු 6-bit Encoding සහ $\text{GF}(2^6)$ Error Correction (`SinhaCheck`)](#9-සිංහල-අකුරු-6-bit-encoding-සහ-textgf26-error-correction-sinhacheck)

---

## 1. මූලික ගණිත සංකල්ප (Basic Building Blocks)

උසස් සූත්‍රවලට යන්න කලින් මේ මූලික දේවල් 4 තේරුම් ගත්තොත් ඉතිරි සියල්ල හරිම සරලයි:

1. **Bit සහ Byte:** පරිගණකයේ හැම දත්තයක්ම `0` සහ `1` (bits) වලින් හැදිලා තියෙන්නේ. Bit 8ක් = Byte 1ක් ($0$ සිට $255$ දක්වා සංඛ්‍යාවක්).
2. **XOR ($\oplus$):** Bit දෙක සමාන නම් `0`, වෙනස් නම් `1` ලැබෙන මෙහෙයුමයි. විශේෂත්වය නම් එකම key එකෙන් දෙපාරක් XOR කළොත් මුල් අගය ආපහු ලැබීමයි:
   $$(A \oplus K) \oplus K = A$$
   Encryption සහ Decryption වල මූලික පදනම මෙයයි.
3. **Modulo ($\bmod$):** බෙදීමෙන් පසු ඉතිරි වන ශේෂයයි. උදාහරණයක් ලෙස $17 \bmod 16 = 1$. අගයන් නිශ්චිත සීමාවක් ඇතුළේ තියාගන්න මෙය භාවිතා වේ.
4. **Bit Shift ($\ll, \gg$):** Bit පේළියක් වමට ($\ll$) හෝ දකුණට ($\gg$) තල්ලු කිරීමයි. Byte 8ක් එක 64-bit සංඛ්‍යාවක් ඇතුළේ අසුරන්න (`<< 8*i`) මෙය භාවිතා වේ.

---

## 2. $\text{GF}(2^8)$ Finite Field ගණිතය

File: [sinha/core/gf.py](../sinha/core/gf.py)

### සරල පැහැදිලි කිරීම (Basic)
සාමාන්‍ය ගුණ කිරීමකදී $200 \times 50 = 10000$ වගේ ලොකු අගයන් එනවා - Byte එකකට (`0..255`) ඒක ඉඩ මදි. **$\text{GF}(2^8)$ (Galois Field)** කියන්නේ `0..255` අතර ඕනෑම Byte දෙකක් එකතු කළත් (XOR), ගුණ කළත්, බෙදුවත් පිළිතුරත් හැමවිටම `0..255` ඇතුළේම රැඳෙන විශේෂ ගණිත ලෝකයකි.

### උසස් ගණිතය (Advanced Math)
සෑම Byte එකක්ම $\mathbb{F}_2[x]$ හි 7 වන හෝ ඊට අඩු මාත්‍රාවේ බහුපදයක් (polynomial) ලෙස සලකයි. ගුණ කිරීමෙන් පසු ඉතිරි ගණනයට භාවිතා කරන irreducible polynomial එක:

$$m(x) = x^8 + x^4 + x^3 + x^2 + 1 \quad (\texttt{0x11D})$$

Generator $\alpha = x$ (`0x02`) මඟින් `EXP` සහ `LOG` වගු පූර්ව-ගණනය කරයි:

$$\text{EXP}[i] = \alpha^i \pmod{m(x)} \quad (0 \le i < 510), \qquad \text{LOG}[\text{EXP}[i]] = i \quad (0 \le i < 255)$$

- **ගුණ කිරීම (`gmul`):**
  $$a \odot b = \begin{cases} 0 & \text{if } a = 0 \text{ or } b = 0, \\ \text{EXP}[\text{LOG}[a] + \text{LOG}[b]] & \text{otherwise} \end{cases}$$
- **ප්‍රතිලෝමය (`ginv`, Multiplicative Inverse):** $a \odot a^{-1} = 1$ වන අගයයි ($0 \mapsto 0$). $|\text{GF}(2^8)^\times| = 255$ නිසා:
  $$\text{ginv}(a) = a^{-1} = a^{254} = \begin{cases} 0 & \text{if } a = 0, \\ \text{EXP}[255 - \text{LOG}[a]] & \text{otherwise} \end{cases}$$

---

## 3. S-box, Cauchy MDS Matrix සහ `SinhaPerm` (512-bit SPN)

File: [sinha/core/permutation.py](../sinha/core/permutation.py)

### සරල පැහැදිලි කිරීම (Basic)
රහස් කේතයක් ශක්තිමත් වෙන්න නම් ප්‍රධාන දේවල් 2ක් අවශ්‍යයි (Claude Shannon ගේ මූලධර්ම):
1. **Confusion (අවුල් කිරීම - S-box):** Input Byte එකක් වෙනස් කළොත් output එක සරල ගණිතයකින් අනුමාන කරන්න බැරි වෙන විදියට වෙනස් කිරීම.
2. **Diffusion (පැතිරවීම - MDS Matrix & Shift):** Input එකේ එක bit එකක් හෝ වෙනස් කළොත්, මුළු 64-byte state එක පුරාම ඉක්මනින්ම වෙනස පැතිරී යාම (Avalanche effect).

`SinhaPerm` මේ පියවර 12 වතාවක් (`ROUNDS = 12`) නැවත නැවත සිදු කරමින් 64-byte (512-bit) state එක සම්පූර්ණයෙන්ම මිශ්‍ර කරයි.

### උසස් ගණිතය (Advanced Math)

#### 3.1 S-box ($S : \{0,\dots,255\} \to \{0,\dots,255\}$)
$\text{GF}(2^8)$ ප්‍රතිලෝමය මත $\mathbb{F}_2^8$ affine පරිණාමනයක් යොදයි ($c = \texttt{0x9D}$, base $= \texttt{0xCB}$):

$$S(x) = \big(A \cdot \text{ginv}(x)\big) \oplus c, \qquad S(x)_i = \text{parity}\big(\text{rotl}_8(\texttt{0xCB}, i) \mathbin{\&} \text{ginv}(x)\big) \oplus c_i$$

- **Bijective**, fixed points $= 0$ ($S(x) \ne x$), complement fixed points $= 0$ ($S(x) \ne x \oplus \texttt{0xFF}$).
- **Differential Uniformity:** $\text{DU} = 4$ (AES හා සමාන ප්‍රශස්ත අගය).
- **Nonlinearity:** $\text{NL} = 112$, **Algebraic Degree:** $7$.

#### 3.2 Cauchy MDS Matrix ($8 \times 8$)
$x_i = i$ සහ $y_j = 8 + j$ ($i,j \in \{0,\dots,7\}$) සඳහා:

$$M_{i,j} = \frac{1}{x_i \oplus y_j} = \text{ginv}\big(i \oplus (8 + j)\big)$$

සෑම square submatrix එකක්ම invertible වන අතර **MDS Branch Number** එක:

$$\mathcal{B}(M) = \min_{v \ne 0} \big(\text{wt}_B(v) + \text{wt}_B(M \cdot v)\big) = 9$$

#### 3.3 T-Tables, Round Constants සහ SPN Round සූත්‍රය
වේගවත් ක්‍රියාත්මක කිරීම සඳහා $r \in \{0,\dots,7\}$ සහ $x \in \{0,\dots,255\}$ වලට 64-bit T-tables ගණනය කරයි:

$$T_r[x] = \bigoplus_{i=0}^{7} \big((M_{i,r} \odot S[x]) \ll 8i\big)$$

Round $r \in \{0,\dots,11\}$ සහ column $c \in \{0,\dots,7\}$ සඳහා Round Constant:

$$RC[r][c] = \bigoplus_{i=0}^{7} \Big(S\big[(67r + 31i + 8c + 1) \bmod 256\big] \oplus \text{EXP}\big[(64r + 8c + i) \bmod 255\big]\Big) \ll 8i$$

512-bit state එක 64-bit columns 8ක් $(c_0,\dots,c_7)$ ලෙස තබාගෙන එක් round එකකදී:

$$c'_{j} = \left(\bigoplus_{r=0}^{7} T_r\!\left[\big(c_{(j + r) \bmod 8} \gg 8r\big) \mathbin{\&} \texttt{0xFF}\right]\right) \oplus RC[\text{round}][j], \qquad j \in \{0,\dots,7\}$$

Wide-trail theorem අනුව round 4ක් තුළ අවම වශයෙන් සක්‍රිය S-boxes $9 \times 9 = 81$ ක් ක්‍රියාත්මක වේ.

---

## 4. Sponge (`xof`) සහ Domain Separation

File: [sinha/core/sponge.py](../sinha/core/sponge.py)

### සරල පැහැදිලි කිරීම (Basic)
Sponge එකක් වැඩ කරන්නේ සැබෑ ස්පොන්ජ් එකක් වගේ:
1. **Absorb (උරා ගැනීම):** ඔබ දෙන දත්ත (ඕනෑම දිගක්) Byte 16 බැගින් කැබලි වලට කඩලා state එකට XOR කරමින් `perm()` කරනවා.
2. **Squeeze (මිරිකා ගැනීම):** දත්ත ඔක්කොම උරා ගත්තාට පස්සේ, අවශ්‍ය තරම් random වගේ පෙනෙන Bytes (`outlen`) state එකේ මුල් Byte 16න් පිටතට ගන්නවා.

State එක 64 bytes (512 bits). එයින් මුල් **16 bytes (128 bits = `RATE`)** විතරයි input/output එක්ක ගනුදෙනු කරන්නේ. ඉතිරි **48 bytes (384 bits = Capacity)** රහසිගතව ඇතුළේ තියෙන නිසා පිටතින් state එක අනුමාන කරන්න බෑ.

### උසස් ගණිතය (Advanced Math)
- State $S \in \{0,1\}^{512}$, Rate $r = 128$ bits (`RATE = 16`), Capacity $c = 384$ bits $\Rightarrow$ generic sponge security $c/2 = 192$ bits.
- **Initialization:** $S[48:56] = \texttt{b"SINHA-v2"}$, $S[56] = \text{domain}$, $S[57] = 16$, පසුව $S \leftarrow \text{perm}(S)$.
- **Padding ($\text{pad10}^*$):** $\text{pad}(M) = M \parallel \texttt{0x80} \parallel \texttt{0x00}^k$, මෙහි $k = (-|M| - 1) \bmod 16$.
- **Domain Separation (එකම input එක කාර්යය අනුව වෙනස් output දීමට):**
  - `4`: Key checksum | `5`: KDF seed | `6`: KDF output | `7`: Dual mode combiner
  - `8`: `DOM_HASH` | `9`: `DOM_MAC` | `10`: `DOM_ROLL`

---

## 5. Memory-Hard KDF (`ROMix`) සහ Password ශක්තිය

Files: [sinha/kdf/romix.py](../sinha/kdf/romix.py), [sinha/kdf/passwords.py](../sinha/kdf/passwords.py)

### සරල පැහැදිලි කිරීම (Basic)
සාමාන්‍ය password එකක් කෙලින්ම encryption key එකක් විදියට ගත්තොත් hacker කෙනෙකුට GPU යොදාගෙන තත්පරයකට password බිලියන ගණනක් try කරන්න පුළුවන්.
**Memory-Hard KDF (`ROMix`)** මඟින් එක password එකක් පරීක්ෂා කරන්නත් **64 MiB** විතර RAM එකක් (මතකයක්) සහ වැඩි කාලයක් වැය වෙන විදියට හදනවා (`MIN_LOGN = 20`). ඒ නිසා brute-force attack කරන්න ඉතා අමාරු සහ වියදම් අධික වෙනවා.

### උසස් ගණිතය (Advanced Math)

#### 5.1 ROMix (`derive_key`)
$N = 2^{\text{logn}}$ (`MIN_LOGN = 20` $\Rightarrow 2^{20} \times 64\text{ B} = 64\text{ MiB}$, `MAX_LOGN = 22` $\Rightarrow 256\text{ MiB}$), $\text{passes} \in [1, 8]$:

1. **Seed:**
   $$\text{seed} = \text{xof}\big(\text{uint32\_be}(|P|) \parallel P \parallel S \parallel [\text{logn}, \text{passes}],\; 64,\; 5\big)$$
   මෙය `<8Q` ලෙස columns $X$ වෙත unpack කරයි.
2. **එක් Pass එකකදී:**
   - Sequential Fill: $V[i] = X$, $X \leftarrow \text{perm}(X)$ ($i = 0, \dots, N-1$).
   - Random-Access Mix: $\text{idx} = X[0] \mathbin{\&} (N - 1)$, $X \leftarrow \text{perm}(X \oplus V[\text{idx}])$ ($N$ වතාවක්).
3. **Final Key (32 bytes):**
   $$K_{\text{kdf}} = \text{xof}\big(\text{pack}_{<8Q}(X) \parallel S,\; 32,\; 6\big)$$

#### 5.2 Passphrase සහ Entropy
- **Passphrase (`generate_passphrase`):** ව්‍යාංජනාක්ෂර $16$ $\times$ ස්වර $5$ $= 80$ syllables. එක් syllable එකකින් ලැබෙන entropy:
  $$H_{\text{syl}} = \log_2(80) \approx 6.3219 \text{ bits}$$
- **Entropy Estimator (`estimate_entropy`):**
  - Syllable passphrase එකකට ($d$ distinct / $k$ total): $H = d \cdot \log_2(80) + 0.5 \cdot (k - d)$.
  - සාමාන්‍ය password වලට: leetspeak (`013457@$!` $\to$ `oleastasi`) හරහා common words හඳුනාගෙන (`+7` bits), character pool $P$ (`+26` lower, `+26` upper, `+10` digits, `+33` ASCII symbols, `+64` non-ASCII) මඟින් $\text{base} = \log_2(\max(P, 2))$ ගණනය කර repeat/adjacent characters වලට අඩු අගයන් දෙයි.
  - Password-only mode හිදී $H < 64$ bits (`MIN_BITS`) නම් `WeakPasswordError` ලබා දේ.
- **Crack Time:** $t_{\text{sec}} = 2^{\max(\text{bits} - 1, 0)} / \text{guesses\_per\_sec}$.

---

## 6. Encrypt සහ Decrypt (Duplex AEAD & Padme)

Files: [sinha/cipher/aead.py](../sinha/cipher/aead.py), [sinha/cipher/api.py](../sinha/cipher/api.py)

### සරල පැහැදිලි කිරීම (Basic)
`encrypt()` ක්‍රියා කරන ආකාරය පියවර 4කින්:
1. **Salt & Nonce:** හැම encryption එකකදීම අලුත් random `salt` (16B) සහ `nonce` (16B) හදනවා. ඒ නිසා එකම message එක දෙපාරක් encrypt කළත් ciphertext දෙක සම්පූර්ණයෙන්ම වෙනස්!
2. **Length Hiding (Padme):** Message එකේ සැබෑ දිග හංගන්න අමතර `0x00` padding එකතු කරනවා (අවම payload 64B, සිංහල අකුරු 4කට byte 3 බැගින් ගැළපෙන්න 3න් බෙදෙන දිගකට).
3. **Duplex Encrypt + Auth Tag:** Message එක keystream එකෙන් XOR කරලා encrypt කරන ගමන්, ඒක ඇතුළෙන්ම 16-byte (128-bit) **Tag** එකක් හදනවා. Ciphertext එකේ එක අකුරක් හෝ වෙනස් කළොත් decrypt කරද්දී tag එක නොගැළපී `ValueError` එනවා.
4. **සිංහල Encoding:** `salt(16) || nonce(16) || ciphertext(P) || tag(16)` සිංහල අකුරු වලට හරවනවා.

### උසස් ගණිතය (Advanced Math)

#### 6.1 Key Selection (`_secret`) සහ Associated Data (`_ad`)
$\text{mode} = \mathbb{1}[\text{pw} \ne \text{None}] + 2 \cdot \mathbb{1}[\text{key} \ne \text{None}] \in \{1, 2, 3\}$:

$$K = \begin{cases} K_{\text{file}} & \text{mode}=2, \\ K_{\text{kdf}} & \text{mode}=1, \\ \text{xof}(K_{\text{kdf}} \parallel K_{\text{file}}, 32, 7) & \text{mode}=3. \end{cases}$$

$$\text{AD} = \texttt{b"SINHA3.1"} \parallel \text{bytes}([\text{mode}, \text{cost\_log}, \text{cost\_passes}]) \parallel \text{salt}(16) \parallel \text{nonce}(16)$$

#### 6.2 Padme Length Bucketing
$L \ge 2$ සඳහා $e = \lfloor \log_2 L \rfloor$, $s = \lfloor \log_2 e \rfloor + 1$, $\text{mask} = 2^{e-s} - 1$:

$$\text{padme}(L) = (L + \text{mask}) \mathbin{\&} \neg\text{mask}$$

Plaintext length $m$ සඳහා $P' = \max(64, \text{padme}(4+m))$, $P = P' + (-P' \bmod 3)$, සහ payload $= \text{uint32\_be}(m) \parallel \text{pt} \parallel \texttt{0x00}^{P-4-m}$.

#### 6.3 Duplex AEAD Wrap (`_wrap`)
1. $S = N(16) \parallel K(32) \parallel \texttt{b"SINHA-WRAP-v2\textbackslash x00\textbackslash x00\textbackslash x00"}$, $S \leftarrow \text{perm}(S)$, $S[32:64] \leftarrow S[32:64] \oplus K$.
2. $\text{AD} \parallel \texttt{0x80} \parallel \texttt{0x00}^*$ 16-byte blocks ලෙස $S[0:16]$ ට absorb කර `perm(S)` යොදයි.
3. Domain bit: $S[63] \leftarrow S[63] \oplus 1$.
4. සෑම 16-byte block එකක්ම:
   - Encrypt: $C_i = M_i \oplus S[0:16]$, $S[0:16] \leftarrow C_i$, $S \leftarrow \text{perm}(S)$.
   - Decrypt: $M_i = C_i \oplus S[0:16]$, $S[0:16] \leftarrow C_i$, $S \leftarrow \text{perm}(S)$.
5. අවසන් කොටස ($0 \le t < 16$ bytes):
   - Encrypt: $C_{\text{tail}} = M_{\text{tail}} \oplus S[0:t]$, $S[0:t] \leftarrow C_{\text{tail}}$, $S[t] \leftarrow S[t] \oplus \texttt{0x80}$.
   - Decrypt: $M_{\text{tail}} = C_{\text{tail}} \oplus S[0:t]$, $S[0:t] \leftarrow C_{\text{tail}}$, $S[t] \leftarrow S[t] \oplus \texttt{0x80}$.
6. Finalization & 128-bit Tag:
   $$S[16:48] \leftarrow S[16:48] \oplus K, \qquad S \leftarrow \text{perm}(S), \qquad T = S[48:64] \oplus K[16:32]$$

---

## 7. Hash, MAC සහ Fingerprint (`SinhaHash`)

File: [sinha/hashing/sponge_hash.py](../sinha/hashing/sponge_hash.py)

### සරල පැහැදිලි කිරීම (Basic)
- **Hash (`sinha_hash`):** ඕනෑම text එකක් හෝ file එකක් ස්ථිර දිගකින් යුත් සිංහල අකුරු **43ක** (258-bit) unique අත්සනකට හරවයි. Input එකේ එක තිතක් හෝ වෙනස් වුණොත් මුළු hash එකම සම්පූර්ණයෙන්ම වෙනස් වේ; නමුත් hash එකෙන් ආපහු මුල් data එක ගන්න බැහැ (one-way).
- **MAC (`sinha_mac` / `mac_verify`):** රහස් key එකකුත් එකතු කරලා හදන hash එකකි. Key එක නැතුව කෙනෙකුට ව්‍යාජ MAC tag එකක් හදන්න බෑ.

### උසස් ගණිතය (Advanced Math)
- Strings පෙර-සැකසුම: Unicode **NFC normalization** (`unicodedata.normalize("NFC", s)`) + UTF-8.
- Sponge domain: `DOM_HASH = 8`, `RATE = 16`. `letters(n=43)` මඟින් $3\lceil n/4 \rceil$ bytes (`33` bytes $\to$ `44` letters) squeeze කර මුල් $n=43$ අකුරු ($43 \times 6 = 258$ bits) ගනී.
- `fingerprint(data, letters=8)`: `sinha_hash(data, 8)` ($48$ bits - collision-resistant නොවේ, සරල සංසන්දනයට පමණි).
- **Keyed MAC (`sinha_mac`):**
  $$\text{MAC}(K, M) = \text{SinhaHash}\big(\text{uint32\_be}(|K|) \parallel K,\; \text{domain}=9,\; \text{normalize}=\text{False}\big).\text{update}(M).\text{letters}(22)$$
  `mac_verify` මඟින් `ord(a) ^ ord(b)` එකතු කරමින් constant-time සංසන්දනය සිදු කරයි.

---

## 8. Rolling Hash (`SinhaRoll` - Non-Cryptographic)

File: [sinha/hashing/rolling.py](../sinha/hashing/rolling.py)

### සරල පැහැදිලි කිරීම (Basic)
මෙය ආරක්ෂාව සඳහා නොව, **වේගවත් සෙවීම (Text Search) සහ Hash Tables** සඳහා සාදා ඇත. දිග වචන පේළියක් ඇතුළේ පොඩි වචනයක් තියෙන තැන් ඉක්මනින්ම හොයාගන්න (`find_all`), මුල සිට අගට යද්දී මුල් අකුර අයින් කරලා ඊළඟ අකුර එකතු කරලා hash එක update කරනවා (Rolling window).

### උසස් ගණිතය (Advanced Math)
- **Mersenne Prime:** $P_{61} = 2^{61} - 1$.
- **Base:** $b = (\text{uint64\_be}(\text{xof}(\text{seed}, 8, 10)) \bmod (P_{61} - 1024)) + 512 \in [512, P_{61} - 513]$.
- **Polynomial Hash:** $v_i = \text{ord}(s_i) + 1$ (NFC normalize කරන ලද strings හෝ bytes):
  $$H_b(s) = \left(\sum_{i=0}^{n-1} v_i \cdot b^{n-1-i}\right) \bmod P_{61}, \qquad \Pr[H_b(s) = H_b(t)] \le \frac{n - 1}{P_{61} - 1024}$$
- **Fibonacci Bucket Mapping (`bucket_of`):** `_A64 = 0x9E3779B97F4A7C15` $\approx \lfloor 2^{64}/\varphi \rfloor$:
  $$x = (h \cdot \texttt{0x9E3779B97F4A7C15}) \mathbin{\&} (2^{64} - 1), \qquad \text{bucket}(h, m) = \left\lfloor \frac{x \cdot m}{2^{64}} \right\rfloor$$
- **Rabin-Karp (`find_all`):** Raw code points ($\text{ord}(c)+1$) මත $O(1)$ window update:
  $$H_{\text{win}}(i+1) = \Big(\big(H_{\text{win}}(i) - t_i \cdot b^{m-1}\big) \cdot b + t_{i+m}\Big) \bmod P_{61}$$

---

## 9. සිංහල අකුරු 6-bit Encoding සහ $\text{GF}(2^6)$ Error Correction (`SinhaCheck`)

Files: [sinha/encoding/codec.py](../sinha/encoding/codec.py), [sinha/encoding/checks.py](../sinha/encoding/checks.py)

### සරල පැහැදිලි කිරීම (Basic)
- **6-bit Codec:** `ALPHABET` එකේ සිංහල අකුරු **64ක්** තියෙනවා ($2^6 = 64$, එනම් එක අකුරකින් bit 6ක් පෙන්වන්න පුළුවන්). Byte 3ක් (= bits 24) සිංහල අකුරු 4කට ($4 \times 6 = 24$ bits) කෙලින්ම හරවනවා.
- **`SinhaCheck` (Typo නිවැරදි කිරීම):** අකුරු පේළියක් කෙනෙකුට කියවද්දී හෝ type කරද්දී **අකුරු 1ක් වැරදුණොත්**, අගට එකතු කරන check අකුරු 2 (`with_check`) මඟින් වැරදුණු තැන හරියටම හොයලා ඉබේම නිවැරදි කරනවා (`correct_check`). අකුරු 2ක් වැරදුණොත් ඒ බව හඳුනා ගන්නවා.

### උසස් ගණිතය (Advanced Math)

#### 9.1 3-Byte $\leftrightarrow$ 4-Letter Bijection
`ALPHABET` = `U+0D85..U+0DC6` (category `"Lo"`) $+$ `U+0DE6..U+0DEA` (මුළු 64). 24-bit integer $V$ සඳහා:

$$(s_0, s_1, s_2, s_3) = \big((V \gg 18) \mathbin{\&} 63,\; (V \gg 12) \mathbin{\&} 63,\; (V \gg 6) \mathbin{\&} 63,\; V \mathbin{\&} 63\big)$$

`generate_key()`: $K \leftarrow \{0,1\}^{256}$, $c = \text{xof}(K, 1, 4)$, $K \parallel c$ (33 bytes $\to$ අකුරු 44).

#### 9.2 $\text{GF}(2^6)$ SECDED Syndrome Decoding
Irreducible polynomial $x^6 + x + 1$ (`0x43`) සහ generator $\alpha = x$ (order $63$) යටතේ, $1 \le k \le 63$ data symbols $d_0, \dots, d_{k-1} \in \{0,\dots,63\}$ සඳහා check symbols $(p_0, p_1)$:

$$p_0 = \bigoplus_{i=0}^{k-1} d_i, \qquad p_1 = \bigoplus_{i=0}^{k-1} (\alpha^i \odot d_i)$$

ලැබුණු $(d'_0,\dots,d'_{k-1}, r_0, r_1)$ වලින් syndromes $S_0 = p'_0 \oplus r_0$ සහ $S_1 = p'_1 \oplus r_1$ ගණනය කරයි:

- $S_0 = 0, S_1 = 0 \implies$ නිවැරදියි (`ok`).
- $S_0 \ne 0, S_1 = 0 \implies$ `check0` වැරදියි ($r_0 \leftarrow r_0 \oplus S_0$).
- $S_0 = 0, S_1 \ne 0 \implies$ `check1` වැරදියි ($r_1 \leftarrow r_1 \oplus S_1$).
- $S_0 \ne 0, S_1 \ne 0 \implies$ තනි දෝෂයකදී $S_1 = \alpha^i \odot S_0$ බැවින්:
  $$i = \big(\text{LOG}_6[S_1] - \text{LOG}_6[S_0]\big) \bmod 63$$
  $i < k$ නම් $d'_i \leftarrow d'_i \oplus S_0$ ලෙස නිවැරදි කරයි; $i \ge k$ නම් දෝෂ 2ක් හෝ වැඩි ගණනක් ඇත (`uncorrectable`).
