# Mini 密码学基础 5 — 后量子密码学

**从零构建、零外部依赖的 C 实现**，涵盖后量子密码学原语与协议。本模块覆盖五大 PQC 家族（格、编码、多变量、哈希、同源）、NIST 标准化过程、混合密钥交换以及量子威胁模型（Shor 算法）。每个子模块对标 MIT、Stanford、CMU、Oxford 研究生课程。

## 子模块

| 子模块 | 主题 | 对标课程 |
|--------|------|----------|
| [mini-code-based-crypto-mceliece](mini-code-based-crypto-mceliece/) | McEliece 密码系统、二元 Goppa 码、纠错码、Patterson 译码、GF(2^m) 算术 | MIT 6.876、Stanford CS355 |
| [mini-hash-based-signatures](mini-hash-based-signatures/) | SPHINCS+ 无状态签名、XMSS 有状态签名、Lamport/Winternitz OTS、Merkle 树、WOTS+ 链 | MIT 6.875、Stanford CS255 |
| [mini-hybrid-key-exchange](mini-hybrid-key-exchange/) | 混合 KEM（经典 + 后量子）、组合函数（XOR/HKDF/Dual-PRF）、IND-CCA2 鲁棒组合 | MIT 6.875、Stanford CS355 |
| [mini-isogeny-based-crypto-sike](mini-isogeny-based-crypto-sike/) | SIKE/SIDH 协议、超奇异同源图、Vélu 公式、Montgomery 曲线算术、F_p² 域运算 | MIT 6.875、Stanford CS355、CMU 15-855 |
| [mini-lattice-based-crypto-sis](mini-lattice-based-crypto-sis/) | SIS/ISIS 问题、整数格、陷门采样（MP12）、离散高斯、Ajtai 归约 | MIT 6.876、Stanford CS355 |
| [mini-multivariate-crypto](mini-multivariate-crypto/) | HFE 加密、Oil-and-Vinegar 签名、Rainbow 方案、MQ 问题、XL/Gröbner 攻击、GF(256) 多项式 | MIT 6.875、Stanford CS355、Princeton COS 522 |
| [mini-nist-pqc-standardization](mini-nist-pqc-standardization/) | NIST PQC 第 1-4 轮、FIPS 203/204/205（ML-KEM、ML-DSA、SLH-DSA）、KEM/签名 API、安全等级 1-5 | Princeton COS 522、MIT 6.845、Oxford Advanced Complexity |
| [mini-shors-algorithm-threat](mini-shors-algorithm-threat/) | Shor 因子分解/离散对数算法、Grover 搜索、量子威胁模型、密钥规模迁移、密码资产清单分析 | MIT 6.845、Princeton COS 551、Oxford Quantum Computing |

## 设计理念

- **零外部依赖** — 纯 C（C99/C11），仅使用 `libc` 和 `libm`
- **模块自包含** — 每个目录自带 `Makefile`、`include/`、`src/`、`docs/`、`demos/`、`tests/`
- **理论到代码映射** — 每个模块的 .h 文件结构直接对标教科书定义、定理与算法
- **教学保真度** — 实现面向理解而非生产用途；每个方案都暴露其完整代数结构

## 构建

每个模块独立构建。进入模块目录并运行：

```bash
cd mini-code-based-crypto-mceliece
make all    # 构建全部
make test   # 运行测试
```

需要 **GCC** 和 **GNU Make**。

## 项目结构

```
mini-crypto-foundations-5-post-quantum/
├── mini-code-based-crypto-mceliece/   # McEliece 基于编码的密码系统
├── mini-hash-based-signatures/        # SPHINCS+、XMSS 基于哈希的签名
├── mini-hybrid-key-exchange/          # 经典 + 后量子混合 KEM
├── mini-isogeny-based-crypto-sike/    # SIKE/SIDH 超奇异同源 KEM
├── mini-lattice-based-crypto-sis/     # SIS 基于格的密码学
├── mini-multivariate-crypto/          # HFE、Oil-and-Vinegar 多变量密码
├── mini-nist-pqc-standardization/     # NIST PQC FIPS 203/204/205 标准
└── mini-shors-algorithm-threat/       # Shor 量子算法对经典密码的威胁
```

## 许可证

MIT
