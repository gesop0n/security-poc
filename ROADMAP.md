# 実験・記事執筆ロードマップ

Go（`net/http` / `go test -race` / Docker Compose）を使い、「よくある前提を小さな実験・自動テスト・計測で壊して確かめる」形式でバックエンド開発・インフラ領域を体系的に検証するためのロードマップです。

## Phase 0: 通信路の基礎（完了）

| 状態 | # | テーマ | 実験の焦点 | 主な一次資料 | 主に使う構成 |
| --- | --- | --- | --- | --- | --- |
| [x] | 0 | HTTP / HTTPS・MITM・HSTS | 平文盗聴、証明書検証スキップによる MITM、HTTP → HTTPS リダイレクト時の初回漏えいと HSTS | RFC 8446 / RFC 6797 | Kotlin / Ktor（公開済み） |

## Phase 1: 認証・認可と Web 境界（アプリ × プロトコル）

| 状態 | # | テーマ | 実験の焦点 | 主な一次資料 | 主に使う構成 |
| --- | --- | --- | --- | --- | --- |
| [ ] | 1 | マルチテナント認可漏れ（BOLA）と PostgreSQL RLS | アプリ層の条件漏れによる越境、RLS 防御、プール再利用時の `SET LOCAL` の罠 | PostgreSQL Docs / OWASP API Top 10 | Go + PostgreSQL |
| [ ] | 2 | Cookie 属性とセッション防御 | `Secure` 漏れ、`Domain` 上書きと `__Host-`、`SameSite=Lax` の限界 | RFC 6265 / 6265bis / 6454 | Go (`net/http`) |
| [ ] | 3 | CORS の誤設定と単純リクエストの副作用 | `Origin` 反射＋Credentials 漏えい、プリフライトなしでの状態変更 | RFC 6454 / Fetch Spec | Go + 簡易 HTML |
| [ ] | 4 | JWT 検証の落とし穴と権限剥奪・失効戦略 | `alg: none`・鍵混同、`aud` 未検証、剥奪後の残留と Introspection / Status List | RFC 7515 / 7519 / 7662 / 8725 / Status List | Go + Redis |
| [ ] | 5 | 漏れた Bearer トークンと DPoP / mTLS | トークン持ち出しリプレイ、DPoP 署名・クライアント証明書による束縛、ホスト名・失効検証 | RFC 5280 / 6750 / 6960 / 8705 / 9449 / 9525 | Go (`crypto/tls`) |
| [ ] | 6 | OAuth 2.0 認可コード横取り・Confused Deputy | `state` / PKCE なし攻撃、サービス間トークン流用と `aud` / Token Exchange | RFC 6749 / 7636 / 8693 / 8707 / 9207 / 9700 | Go（複数サービス） |
| [ ] | 7 | RBAC の限界と ABAC / ReBAC 設計 | 状態・所有権・階層権限の破綻と関係性モデル比較 | Google Zanzibar 論文 | Go + PostgreSQL |

## Phase 2: プロキシ・ネットワーク・プロセス運用（インフラ入口）

| 状態 | # | テーマ | 実験の焦点 | 主な一次資料 | 主に使う構成 |
| --- | --- | --- | --- | --- | --- |
| [ ] | 8 | `X-Forwarded-For` 偽装と IP 制限・レート制限突破 | 先頭 IP 信頼の破綻と、信頼プロキシ段数指定による防御 | RFC 7239 | Go + Nginx |
| [ ] | 9 | API Gateway とバックエンドのパス解釈ズレ | `..` / `%61` / 末尾スラッシュの正規化差による認可バイパス | RFC 3986 / 9110 | Go + Nginx |
| [ ] | 10 | HTTP 共有キャッシュ誤設定による情報漏えい | `private` / `no-store` 忘れによる他ユーザー応答流出、`no-cache` との差、`Vary` 不足 | RFC 9110 / 9111 | Go（オリジン＋キャッシュプロキシ） |
| [ ] | 11 | Keep-Alive タイムアウトのズレによる `502` | プロキシ側タイムアウト > アプリ側タイムアウトで起きる接続再利用失敗 | RFC 9112 / Nginx Docs | Go + Nginx |
| [ ] | 12 | Graceful Shutdown とゼロダウンタイムデプロイ | `SIGTERM` 強制切断、`http.Server.Shutdown`、LB 切り離し待ち（`preStop` 相当）の失敗率比較 | Google SRE Book | Go + プロキシ |
| [ ] | 13 | コネクションプール枯渇と TCP `TIME_WAIT` | `http.Client` 都度生成によるポート枯渇、DB プール過剰時の性能低下 | RFC 9293 | Go + PostgreSQL |

## Phase 3: DB・整合性・予約と決済（データ層）

| 状態 | # | テーマ | 実験の焦点 | 主な一次資料 | 主に使う構成 |
| --- | --- | --- | --- | --- | --- |
| [ ] | 14 | トランザクション分離レベルと並列更新 | Lost Update の再現、悲観ロック・楽観ロック・条件付き `UPDATE` の比較 | Berenson et al. (1995) / DDIA | Go + PostgreSQL |
| [ ] | 15 | デッドロックとロック範囲の広がり | ロック順序逆転によるデッドロック、インデックス不足による広域ロック | PostgreSQL / MySQL Docs | Go + PostgreSQL |
| [ ] | 16 | `Idempotency-Key` と二重実行防止 | 並列チェックすり抜け、DB ユニーク制約＋処理中状態管理＋別ペイロード拒否 | `draft-ietf-httpapi-idempotency-key-header` | Go + PostgreSQL |
| [ ] | 17 | 予約の仮確保と自動取消のレースコンディション | 期限切れ取消バッチと決済確定の同時実行による不整合と状態遷移制御 | DDIA | Go + PostgreSQL |
| [ ] | 18 | インデックスとページネーション（`OFFSET` vs カーソル） | 複合インデックス順序・関数適用の `EXPLAIN ANALYZE`、挿入・削除による重複と欠落 | PostgreSQL Docs | Go + PostgreSQL |
| [ ] | 19 | 分散ユニーク ID（UUIDv4 vs UUIDv7 / Snowflake） | 大量 INSERT 時のインデックス肥大・順序性・時刻逆行時の重複検証 | RFC 9562 | Go + PostgreSQL |

## Phase 4: 耐障害性・非同期・スケーラビリティ（システムデザイン）

| 状態 | # | テーマ | 実験の焦点 | 主な一次資料 | 主に使う構成 |
| --- | --- | --- | --- | --- | --- |
| [ ] | 20 | タイムアウト未設定とリトライストーム | 遅延モックによるプール枯渇、固定リトライ悪化と Exponential Backoff + Jitter | Amazon Builders' Library / RFC 9110 | Go (`context` / `net/http`) |
| [ ] | 21 | Rate Limit アルゴリズム比較 | Fixed Window 境界バースト vs Sliding Window vs Token Bucket | `draft-ietf-httpapi-ratelimit-headers` / RFC 6585 | Go + Redis |
| [ ] | 22 | キャッシュスタンプピードと Singleflight | TTL 切れ時の DB 殺到と `x/sync/singleflight`・TTL ジッターによる抑制 | Amazon Builders' Library | Go + Redis + PostgreSQL |
| [ ] | 23 | 二重書き込み問題と Transactional Outbox | DB 保存後クラッシュ・ロールバック不整合、Outbox＋冪等コンシューマー | Azure Cloud Design Patterns / DDIA | Go + PostgreSQL + Queue |
| [ ] | 24 | Consistent Hashing vs `hash(key) % N` | ノード増減時の再配置率・キャッシュミス率・仮想ノードによる偏り改善 | Karger et al. / Amazon Dynamo 論文 | Go（単体シミュレーション＋複数ノード） |
| [ ] | 25 | ステートフル接続（WebSocket）の水平スケール | 2 台構成でのメッセージ不達再現と Redis Pub/Sub による配信 | RFC 6455 | Go + Nginx + Redis |
| [ ] | 26 | タイムラインの Fan-out on Write vs Read | フォロワー数による書き込み遅延・読み取り遅延の境界実測 | DDIA / システムデザイン定番 | Go + PostgreSQL + Redis |
| [ ] | 27 | 署名付き URL とファイルアップロード防御 | アプリ中継の帯域詰まり vs MinIO 直接アップロード、MIME 偽装・SVG XSS | RFC 6266 | Go + MinIO |

## 番外編: プロトコル深掘り・セキュリティ実験

| 状態 | テーマ | 実験の焦点 | 主な一次資料 |
| --- | --- | --- | --- |
| [ ] | DNS Rebinding による SSRF | 小さな偽 DNS サーバーで TOCTOU（検証時と実接続時の IP 切替）を再現 | RFC 1035 / 3986 |
| [ ] | HTTP Request Smuggling | `Content-Length` と `Transfer-Encoding` の解釈差でプロキシ遮断を突破 | RFC 9112 |
| [ ] | JSON パーサー差分 | 重複キー・64 bit 整数の言語間パーサー差による認可すり抜け | RFC 8259 / 8785 |
| [ ] | HTTP/2 HoL Blocking vs HTTP/3（QUIC） | パケットロス環境での複数ストリーム遅延を比較 | RFC 9113 / 9114 / 9000 |
| [ ] | WebSocket CSWSH / Webhook 署名 | `Origin` 未検証による乗っ取り、HMAC リプレイ・定数時間比較 | RFC 6455 / 9421 / 9530 |

## 最初の 5 本のおすすめ順（バランス重視）

1. `#1` マルチテナント認可漏れ（BOLA）と PostgreSQL RLS（認可 × DB）
2. `#11` Keep-Alive タイムアウトのズレによる `502` または `#12` Graceful Shutdown（インフラ入口 × Go）
3. `#14` トランザクション分離レベルと並列更新（DB 整合性 × goroutine）
4. `#20` タイムアウト未設定とリトライストーム または `#22` キャッシュスタンプピードと Singleflight（耐障害性）
5. `#24` Consistent Hashing vs `hash(key) % N` または `#25` WebSocket 水平スケール（スケーラビリティ）

## 主な一次資料リンク

- [Amazon Builders' Library](https://aws.amazon.com/builders-library/)
- [Google SRE Books](https://sre.google/books/)
- [Azure Cloud Design Patterns](https://learn.microsoft.com/en-us/azure/architecture/patterns/)
- [Raft Consensus Algorithm](https://raft.github.io/)
- [W3C Trace Context](https://www.w3.org/TR/trace-context/)
- [OpenTelemetry Specification](https://opentelemetry.io/docs/specs/otel/)
