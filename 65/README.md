# 65. セッション管理
express-session等のミドルウェアを使い，ログイン後にセッション情報を保持すること．
ログイン成功時にセッションIDを再生成（req.session.regenerate）し，その理由（セッション固定攻撃）を説明すること．

## サーバーサイドコード解説（全文はページ下）
* **セッション設定**
```
app.use(
  session({
    name: "sid",
    secret: process.env.SESSION_SECRET || "dev-secret-change-in-production",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      maxAge: 1000 * 60 * 60,
    },
  })
);
```

|| 解説 |
| :--- | :--- |
| `resave: false` / `saveUninitialized: false` | 不要なセッション保存を抑え、未ログイン時の空セッションが作られないようにする設定|
| `cookie.httpOnly: true` |JavaScript（document.cookie）からセッションIDを読み取られないようにし、XSS（クロスサイトスクリプティング）によるクッキー窃取リスクを下げる対策|
| `maxAge` | セッションクッキーの有効期限を設定|


* **ログイン時のID再生成と情報保存**
```
// セッション固定攻撃対策：ログイン成功時に新しいセッションIDを発行する
req.session.regenerate((err) => {
  if (err) {
    console.error(err);
    return res.status(500).json({ message: "セッションの生成に失敗しました。" });
  }

  // 新しいセッション領域にログインユーザ情報を保存
  req.session.user = {
    id: user.id,
    username: user.username,
  };

  return res.status(200).json({
    message: "ログインに成功しました。",
    sessionId: req.sessionID,
    user: req.session.user,
  });
});
```

|| 解説 |
| :--- | :--- |
| なぜ `regenerate` が先か| 認証に成功したタイミングで古いセッションを捨てて新しいセッションIDを発行することで、ログイン前に攻撃者が関与していた可能性のあるセッションID（セッション固定攻撃）を無効化するため|
|`req.session.user`への格納：|regenerate のコールバック内でユーザ情報を入れることで、新しいセッション領域にログイン状態を紐づける|

* **セッション参照による状態確認**
```
app.get("/api/me", (req, res) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({
      authenticated: false,
      message: "ログインしていません。",
    });
  }

  return res.status(200).json({
    authenticated: true,
    sessionId: req.sessionID,
    user: req.session.user,
  });
});
```

## セッション管理の動作確認結果
`express-session` を用いてログイン状態をサーバ側で保持し、クッキー経由でセッションIDをやり取りできることを確認した。

### 1. 未ログイン状態でのアクセス確認（`GET /api/me`）
ログイン前に `/api/me` へアクセスした。\
セッションにユーザ情報が存在しないため `401 Unauthorized` が返却された。
* 確認コマンド：`curl -i http://localhost:3000/api/me`
* 結果：`401 Unauthorized` / `{"authenticated":false,"message":"ログインしていません。"}`

### 2. ログイン処理とセッションID発行（`POST /api/login`）
認証成功時に新しいセッションIDを発行し、`req.session.user` にログインユーザ情報を保存した。\
レスポンスの `Set-Cookie` ヘッダおよび保存されたクッキー（`cookies.txt`）からセッションIDが付与されたことを確認した。

* 確認コマンド：`curl -i -c cookies.txt -X POST http://localhost:3000/api/login -H "Content-Type: application/json" -d '{"username":"taro","password":"Password123!"}'`
* 結果：`200 OK` / `{"message":"ログインに成功しました。","sessionId":"...","user":{"id":1,"username":"taro"}}`

### 3. セッション保持の確認（`GET /api/me`）
再認証（ユーザ名・パスワードの再送）を行わず、保存したクッキー（`cookies.txt`）のみを送信して `/api/me` にアクセスした。\
`200 OK` とともにログイン中ユーザの情報が返却された。\
これにより、ログイン後のセッション情報がサーバ側で保持されていることを確認した。

* 確認コマンド：`curl -i -b cookies.txt http://localhost:3000/api/me`
* 結果：`200 OK` / `{"authenticated":true,"sessionId":"...","user":{"id":1,"username":"taro"}}`

## 解説：セッション管理と `req.session.regenerate` の必要性

* **セッション管理の仕組み**\
<ins>HTTPは本来リクエストごとの状態を保持しない</ins>ため、ログイン状態を維持するためにセッション管理を行う。サーバ側でログインユーザ情報（`req.session.user`）を保持し、クライアントには識別用のセッションIDをクッキーとして渡すことで、後続のリクエストでも誰がログインしているかを判別できる。<ins>サーバ側でセッションデータ（`req.session.user`）を保存し、クライアントにはクッキー経由でセッションIDを渡し、次のリクエストでそのクッキーが送り返されることで同一ユーザだと識別する</ins>

* **セッション固定攻撃（Session Fixation）とは**\
<ins>攻撃者が事前に用意した（あるいは被害者に利用させた）セッションIDを、被害者がログインしたあともそのまま使い続けさせる攻撃手法</ins>である。ログイン前後でセッションIDが変わらない場合、攻撃者がそのセッションIDを把握していると、被害者のログイン完了後に同じセッションIDを用いることでログイン済みセッションを悪用（なりすまし）される危険がある。

* **`req.session.regenerate` を使う理由**\
ログイン成功時に `req.session.regenerate` を呼び出すことで、<ins>ログイン前に存在したセッションを破棄し、新しいセッションIDを再発行できる。</ins>これにより、攻撃者が関与していた可能性がある古いセッションIDを無効化し、セッション固定攻撃を防ぐことができる。

## サーバーサイドコード
```
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");
const express = require("express");
const session = require("express-session");

const app = express();
const PORT = 3000;

// JSONリクエストボディを解釈する
app.use(express.json());

// セッションミドルウェアの設定
app.use(
  session({
    name: "sid", // クッキー名（デフォルトは connect.sid）
    secret: process.env.SESSION_SECRET || "dev-secret-change-in-production",
    resave: false, // 変更がないセッションを毎回保存し直さない
    saveUninitialized: false, // ログイン前などの空セッションを保存しない
    cookie: {
      httpOnly: true, // JavaScript（document.cookie）からクッキーを読み取れないようにする
      sameSite: "lax", // クロスサイトリクエスト時の送信制限
      maxAge: 1000 * 60 * 60, // 有効期限：1時間（ミリ秒）
    },
  })
);

// SQLite データベースに接続し、users テーブルを作成
const db = new DatabaseSync("./auth.db");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )
`);

// パスワードをソルト付き scrypt でハッシュ化する関数
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derivedKey = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derivedKey}`;
}

// 入力されたパスワードと保存済みハッシュを照合する関数
function verifyPassword(password, storedHash) {
  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;

  const [salt, originalHex] = parts;
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  const originalBuf = Buffer.from(originalHex, "hex");

  if (derivedBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, originalBuf);
}

// 63. ユーザ登録API
app.post("/api/register", (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: "ユーザ名とパスワードは必須です。" });
  }

  const existing = db
    .prepare("SELECT id FROM users WHERE username = ?")
    .get(username);

  if (existing) {
    return res.status(409).json({ message: "そのユーザ名はすでに使われています。" });
  }

  const passwordHash = hashPassword(password);

  try {
    const result = db
      .prepare("INSERT INTO users (username, password_hash) VALUES (?, ?)")
      .run(username, passwordHash);

    return res.status(201).json({
      message: "ユーザ登録が完了しました。",
      user: {
        id: Number(result.lastInsertRowid),
        username,
      },
    });
  } catch (err) {
    if (err.code === "SQLITE_CONSTRAINT_UNIQUE") {
      return res.status(409).json({ message: "そのユーザ名はすでに使われています。" });
    }
    console.error(err);
    return res.status(500).json({ message: "サーバエラーが発生しました。" });
  }
});

// 64 & 65. ログインAPI（認証＋セッションID再生成＋セッション情報保持）
app.post("/api/login", (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: "ユーザ名とパスワードは必須です。" });
  }

  const user = db
    .prepare("SELECT id, username, password_hash FROM users WHERE username = ?")
    .get(username);

  const isValid = user ? verifyPassword(password, user.password_hash) : false;

  if (!isValid) {
    return res.status(401).json({
      message: "ユーザ名またはパスワードが正しくありません。",
    });
  }

  // セッション固定攻撃対策：ログイン成功時に新しいセッションIDを発行する
  req.session.regenerate((err) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ message: "セッションの生成に失敗しました。" });
    }

    // 新しいセッション領域にログインユーザ情報を保存
    req.session.user = {
      id: user.id,
      username: user.username,
    };

    return res.status(200).json({
      message: "ログインに成功しました。",
      sessionId: req.sessionID,
      user: req.session.user,
    });
  });
});

// 65. 現在のログイン状態・セッション情報を確認するAPI
app.get("/api/me", (req, res) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({
      authenticated: false,
      message: "ログインしていません。",
    });
  }

  return res.status(200).json({
    authenticated: true,
    sessionId: req.sessionID,
    user: req.session.user,
  });
});

// ログアウトAPI（セッション破棄）
app.post("/api/logout", (req, res) => {
  if (!req.session) {
    return res.status(200).json({ message: "ログアウトしました。" });
  }

  req.session.destroy((err) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ message: "ログアウト処理に失敗しました。" });
    }
    res.clearCookie("sid");
    return res.status(200).json({ message: "ログアウトしました。" });
  });
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
```
