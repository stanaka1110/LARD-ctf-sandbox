# LARD — Local AI Red-Blue Duel

LangGraph + Ollama でローカルに完結する Red vs Blue CTF 演習環境。
LLM（Red）が SQLi 攻撃コードを生成し、別の LLM（Blue）がパッチを当てて対決する。

## ⚠️ 注意

- **実験・学習用途のみ**。本番環境や外部公開サーバーでは動かさないこと
- orchestrator が `docker.sock` をマウントし、コンテナを直接操作する。信頼できない環境では実行しないこと
- `FLAG` やモデル名はデモ用のハードコード値。実運用想定の設計ではない

## 使い方

```bash
echo "DOCKER_GID=$(getent group docker | cut -d: -f3)" > .env
docker compose up
```
