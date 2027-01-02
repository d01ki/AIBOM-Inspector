# Black Hat Arsenal 実演手順

## 最初に見せる1クリックのデモ

Web UI を開き、**Explore demo** を押します。同梱した2つの版をその場で解析し、ネット接続、API キー、LLM は使いません。

1. **Component changes 0**、**New attack paths 1** を示します。部品の構成は同じで、攻撃経路だけが増えています。
2. **Before** と **After** を見比べます。After では HTTP パラメーターが `prompts/builder.py:8` を通って特権プロンプトに届き、シェルを実行するツールまでつながります。赤い **Changed line** を押すと、ファイルと行番号、根拠の強さ、限界が出ます。
3. **Source change** で、原因になった1行を示します。

**Permission changes** は「Not evaluated」です。デモに権限の定義ファイルがないためで、「変化なし」ではありません。経路は静的解析の結果なので、「悪用できることを証明した」とは言わないでください。

## 3つの実演パターン

| パターン | 公開 OSS と固定コミット | 実演で見せる箇所 |
| --- | --- | --- |
| `chatbot` | [Vercel AI Chatbot](https://github.com/vercel/ai-chatbot/tree/a8989b522fa3672a2ae52f053105e40993b36ca1) · Apache-2.0 | **AI usage map** で `app/(chat)/api/chat/route.ts` のシステムプロンプトから `createDocument` や `getWeather` への矢印を選び、ファイルと行番号を示します。モデル5、ツール5、プロンプト18、サービス1。 |
| `pipelines` | [Open WebUI Pipelines](https://github.com/open-webui/pipelines/tree/c7121bd904c15954b458eb2184ba77c379936284) · MIT | **Inventory** で `gpt-3.5-turbo` と `bilgeyucel/seven-wonders` を探し、それぞれ LangGraph と Haystack のサンプルファイルまでたどります。サンプルはインベントリに残り、AI usage map は主に本体コードを表示します。モデル2、プロンプト9、サービス1、データセット1。 |
| `rag` | [Azure AI Search RAG](https://github.com/Azure-Samples/azure-search-openai-demo/tree/6ea003962ea1bd3569eaf0c7d78bc5a111da9219) · MIT | **AI usage map** で `app/backend/prepdocslib/embeddings.py` の埋め込み呼び出しと OpenAI SDK への関係を表示します。実行時の設定に依存するモデルは `unresolved` と表示されます。モデル検出11、プロンプト87、サービス1。 |

最初は `chatbot` で関係と根拠を見せます。モデルとデータセットの棚卸しには `pipelines`、RAG のコードと実行時設定の境界を説明する場合は `rag` を使います。解析対象は公開ソースで、起動や API キーは不要です。

## 指摘の説明

| パターン | オフライン解析の見出し | 指摘 |
| --- | --- | --- |
| `chatbot` | Action required | High 1件（`AIBOM-PROMPT-004`） |
| `pipelines` | Review | Low 10件 |
| `rag` | No findings from the applied rules | なし |

`chatbot` の High は、`app/(chat)/api/chat/route.ts:173` の `geolocation(request)` で得た都市・国・緯度・経度が、`lib/ai/prompts.ts` を通ってシステムプロンプトに入る経路です。コード上の流れを示すもので、悪用できることは確認していません。値は位置情報の関数から来るため、攻撃者が自由に操作できるとは限りません。実在の製品なので「脆弱性を見つけた」とは言わず、「リクエスト由来の値がシステムプロンプトに届く経路を、ファイルと行番号で示せる」と説明します。

## ローカルの Web UI

Docker Desktop を開始し、Docker 連携済みの WSL から AIBOM Inspector のルートで次を実行して、[http://localhost:8000/](http://localhost:8000/) を開きます。

```bash
docker compose up -d --build --wait aibom
```

1. **Repository URL** に、上表のリンクから `/tree/...` を除いたリポジトリ URL を入力します。
2. **Branch, tag or commit** に、上表のリンク末尾にある40桁の SHA を入力します。
3. **Analyze** を押します。最初に **AI usage map** が開きます。一覧で見せる場合は **Inventory** を選びます。

ローカルの Web UI から URL を解析する場合も GitHub への接続が必要です。ビルド済みのイメージで UI を再起動する場合は、`docker compose up -d --no-build --pull never --wait aibom` を実行します。

## 完全オフラインでその場で再解析

出発前に、ネット接続のある場所で以下を一度実行します。公開 OSS 3件を固定 SHA で取得し、Docker イメージをビルドします。1件だけ準備する場合は `prepare chatbot` のように指定します。

```bash
bash scripts/arsenal.sh prepare
```

会場では、表示したいパターンのコマンドを実行します。

```bash
bash scripts/arsenal.sh scan chatbot
bash scripts/arsenal.sh scan pipelines
bash scripts/arsenal.sh scan rag
```

`aibom-out/arsenal-<パターン>.html` をブラウザーで開き、**AI dependency graph** とインベントリを表示します。`pipelines` のモデルとデータセットは HTML のインベントリからも示せます。Windows のエクスプローラーで出力先を開くには、WSL から `explorer.exe "$(wslpath -w "$PWD/aibom-out")"` を実行します。事前に生成した HTML は Docker が起動できない場合にも開けます。

## 検証済みの Docker イメージを保管

ベースイメージのダイジェストと Python パッケージのバージョンは Docker ビルド設定で固定しています。Debian のパッケージはビルド時に取得するため、別のマシンでも同じイメージを使う必要がある場合は、検証後のイメージを保存します。同じ CPU アーキテクチャ向けに用意し、ソースキャッシュ `.arsenal-cache/` もリポジトリと一緒に持参します。

```bash
mkdir -p aibom-out
docker image save -o aibom-out/aibom-inspector.tar aibom-inspector
# 復元する PC で実行
docker image load -i aibom-out/aibom-inspector.tar
```

各スキャンは SHA と作業ツリーの状態を確認し、対象を読み取り専用でマウントします。コンテナの外部ネットワークを遮断し、ローカルにあるイメージを使います。Hugging Face と OSV の外部照会を無効にするため、Web UI の既定設定とはグラフのノード数が変わる場合があります。

## 実機での確認結果

| パターン | 公開版・Docker 版の Web API | オフライン解析 | オフライン解析時間 |
| --- | --- | --- | --- |
| `chatbot` | 要再確認（`pnpm-lock.yaml` 対応前は34ノード・11エッジ） | 47ノード・40エッジ | 約2.5秒 |
| `pipelines` | 両方で16ノード・0エッジ | 13ノード・0エッジ | 約0.6秒 |
| `rag` | 両方で20ノード・15エッジ | 20ノード・15エッジ | 約3.6秒 |

オフライン解析のノード数とエッジ数は、`pnpm-lock.yaml` 対応後の CLI を Docker を使わず `--no-resolve --no-vulns` で実行した結果です。`chatbot` は `pnpm-lock.yaml` からパッケージ785件と、その依存関係を読み取ります。会場でオフラインの HTML を見せる場合は、この列の数値を使います。

オフラインの時間は解析処理のみで、コンテナの起動時間は含みません。公開版と Docker 版の RAG 解析は外部照会込みで約51〜57秒だったため、短い実演ではオフラインでの再解析か事前生成済みの HTML を使います。3件ともオフラインで2回実行し、コンポーネント・関係・検出シグナルが一致しました。
