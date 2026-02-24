# SDFProv (sdf_provider)

## 新增能力（SM3/SM4/SM4-GCM）
- 哈希：SM3（HASH OP），通过 SDF HashInit/Update/Final 实现。
- 对称加解密：SM4 支持 ECB、CBC、GCM 三种模式，密钥两条路径：
  - 原始密钥：Init 直接传入 16 字节密钥，内部调用 `SDF_ImportKey` + Encrypt/DecryptInit。
  - KEK 路径：先 `CRYPT_CTRL_SET_KEK_ID` 设置 KEK 索引；可选
    - `CRYPT_CTRL_GEN_DEK_WITH_KEK` 生成会话密钥（可取回 KEK 包装密钥密文），或
    - 在 Init 时传入 KEK 包装的密钥密文，内部用 `SDF_ImportKeyWithKEK` 导入会话句柄。
  - CBC 需 16 字节 IV；ECB 无 IV；GCM 需 12 字节 Nonce。
  - `CRYPT_CTRL_REINIT_STATUS` 可在持有句柄时重置链路状态（可携带新 IV）。
- **SM4-GCM**（AEAD）：
  - 底层调用 `SDF_AuthEncInit/Update/Final` 和 `SDF_AuthDecInit/Update/Final`。
  - **加密调用顺序**：`CRYPT_CTRL_SET_AAD` → `InitCtx` → `Update` → `Final` → `CRYPT_CTRL_GET_TAG`
  - **解密调用顺序**：`CRYPT_CTRL_SET_TAG`（期望 Tag）→ `CRYPT_CTRL_SET_AAD` → `InitCtx` → `Update` → `Final`（SDF 设备内部验 Tag）

## 新增 demo
- `sm3_hash`: 计算 "abc" 的 SM3 摘要并校验标准向量。
- `sm4_ecb`: SM4-ECB 以固定向量加解密回环并对比标准密文。
- `sm4_cbc`: 单文件覆盖三种路径——RAW 密钥、KEK 生成会话句柄复用、KEK 包装密钥导入回放（CBC 无填充）。
- `sm4_gcm`: SM4-GCM 加密取 Tag，再带 Tag 解密验证，输出明文与原文对比。
（均依赖环境变量 `SDF_LIB_PATH`，可选 `SDF_KEY_PASS`；从当前目录加载 `libSDFProv.so`）

基于 openHiTLS Provider 接口的 SDF 适配实现。  
当前仓库输出的 Provider 名称为 `SDFProv`（对应 `provider=SDFProv`）。

## 能力范围

根据 `src/provider.c` 当前实现，已注册能力如下：

- SM2: 密钥管理（KeyMgmt）、签名/验签（Sign）、非对称加解密（AsymCipher）、密钥交换（KeyExch）
- RSA: 密钥管理（KeyMgmt）、签名/验签（Sign）、非对称加解密（AsymCipher）
- SM3: 哈希摘要（Hash）
- SM4: ECB、CBC、**GCM**（AEAD）对称加解密（SymmCipher）

支持两类密钥使用方式：

- 内部密钥索引（key index，对应 SDF 设备中的内部密钥）
- 外部明文密钥（通过参数设置公私钥）

## 目录结构

- `src/`: Provider 源码
- `demo/`: 示例程序（`sm2_sign`、`sm2_encrypt`、`rsa_sign`、`rsa_encrypt`、`sm3_hash`、`sm4_ecb`、`sm4_cbc`、`sm4_gcm`）
- `CMakeLists.txt`: 构建脚本

## 依赖

- CMake `>= 3.10`
- openHiTLS 头文件与静态库（`libhitls_bsl.a`、`libhitls_crypto.a`）
- SDF SDK 头文件（需提供 `sdf.h`）
- Linux `dlopen` 运行时（链接 `dl`）

## 构建参数

`CMakeLists.txt` 目前要求以下参数：

- `SDF_INCLUDE_DIR`: SDF 头文件目录
- `SDF_LIB_DIR`: SDF 库目录（当前仅作配置检查）
- `SDF_NAME`: SDF 库名（当前仅作配置检查）
- `HITLS_DIR`: openHiTLS 安装目录（内部使用 `include`、`lib`）
- `BUILD_DEMOS`: 是否构建 demo，默认 `ON`

## 构建

```bash
mkdir -p build
cd build
cmake .. \
  -DSDF_INCLUDE_DIR=/path/to/sdf/include \
  -DSDF_LIB_DIR=/path/to/sdf/lib \
  -DSDF_NAME=SDF \
  -DHITLS_DIR=/path/to/hitls \
  -DBUILD_DEMOS=ON
make -j
```

## 测试与示例运行

构建完成后可在 `build/` 目录执行：

```bash
ctest --output-on-failure
```

或手动运行：

```bash
export SDF_LIB_PATH=/path/to/libsdf.so
# export SDF_KEY_PASS=12345678  # 可选，不设置时使用默认口令
./sm2_sign
./sm2_encrypt
./rsa_sign
./rsa_encrypt
./sm3_hash
./sm4_ecb
./sm4_cbc
./sm4_gcm
```

预期成功输出：

- `sm2 sign/verify success`
- `sm2 encrypt/decrypt success`
- `rsa sign/verify success`
- `rsa encrypt/decrypt success`
- `[PASS] Plaintext matches!`（sm4_gcm）

## 运行前提与注意事项

- demo 中使用了固定内部密钥索引：SM2 使用 `keyindex = 10`，RSA 使用 `keyindex = 11`。运行前需确保设备内对应索引密钥已存在。

- demo 在 `Provider_Init` 中通过环境变量传 Provider 参数：`SDF_LIB_PATH`（必填，SDF 动态库路径）和 `SDF_KEY_PASS`（可选，内部密钥访问口令）。

- demo 里通过 `CRYPT_EAL_ProviderSetLoadPath(NULL, "./")` 从当前目录加载 Provider，因此应在 `build/` 目录运行，保证能找到 `libSDFProv.so`。

- 源码 `src/provider.c` 中，`CRYPT_EAL_ProviderInit` 要求从 Provider 参数中传入 `CRYPT_CTRL_LIB_PATH`（SDF 动态库路径，ID=102）；未传会返回 `SDFP_ERR_NULL_INPUT`。

- SM4-GCM：`SGD_SM4_GCM` 默认值为 `0x00002014`，请根据设备 SDK `sdf.h` 确认实际值。

## Provider 参数（当前实现）

定义见 `src/provider.h`：

- `CRYPT_CTRL_PASS` (100): SDF 密钥口令
- `CRYPT_CTRL_KEY_INDEX` (101): 内部密钥索引
- `CRYPT_CTRL_LIB_PATH` (102): SDF 动态库路径（Provider 初始化必需）
- `CRYPT_CTRL_KEY_USAGE` (103): 密钥用途
- `CRYPT_CTRL_GET_KEY_INDEX` (104): 获取密钥索引
- `CRYPT_CTRL_GET_KEY_USAGE` (105): 获取密钥用途
- `CRYPT_CTRL_KEY_PASS` (106): 设置私钥口令
- `CRYPT_CTRL_SET_SM2_SERVER` (107): SM2 密钥交换角色
- `CRYPT_CTRL_EXCH_SET_TMP_PUBKEY` (108): 设置临时公钥
- `CRYPT_CTRL_EXCH_GET_TMP_PUBKEY` (109): 获取临时公钥
- `CRYPT_CTRL_SET_KEK_ID` (110): 设置 KEK 索引（SM4 KEK 模式）
- `CRYPT_CTRL_GEN_DEK_WITH_KEK` (111): 通过 KEK 生成会话密钥，可取回密文
- `CRYPT_CTRL_SET_TAG` (112): AEAD 解密前设置期望 Tag（SM4-GCM）
- `CRYPT_CTRL_REINIT_STATUS` (113): 重置对称密码上下文状态（可带新 IV）

未设置 `CRYPT_CTRL_PASS` 时，内部密钥访问会回退到默认口令 `12345678`（见 `src/provider.h` 中 `DEFAULT_PASS`）。

密钥用途枚举：

- `KEY_USAGE_SIGN = 0`
- `KEY_USAGE_ENC = 1`
- `KEY_USAGE_EXCH = 2`

## License

见 `LICENSE`。
