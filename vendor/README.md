# SDK sources for the SIMD-0759 prototype

The root and `dev-bins` Cargo workspaces use these local crates through `[patch.crates-io]`.
Each directory carries the manifest and source from the published release, with the prototype’s typed signer changes applied.

| Crate | Release | Upstream revision |
|---|---|---|
| `agave-transaction-view` | `10.1.0` | [anza-xyz/agave-sdk `40c3c059`](https://github.com/anza-xyz/agave-sdk/tree/40c3c0594e8a81eaee2bbc802b03b5ac2d20b028/transaction-view) |
| `solana-message` | `6.0.0` | [anza-xyz/solana-sdk `3904641b`](https://github.com/anza-xyz/solana-sdk/tree/3904641b3dbc94221bf7dc84042bb9acf2b0280a/message) |
| `solana-svm-transaction` | `8.0.0` | [anza-xyz/solana-sdk `901eacac`](https://github.com/anza-xyz/solana-sdk/tree/901eacac6c03f095500aca281bbba1961dbaa8e6/svm-transaction) |
| `solana-transaction` | `6.0.0` | [anza-xyz/solana-sdk `f3e156fd`](https://github.com/anza-xyz/solana-sdk/tree/f3e156fdce679f503385a101d3a7cfa6cc13bace/transaction) |

See [the Agave SDK license](../LICENSE) and [the Solana SDK license](LICENSE.solana-sdk).
