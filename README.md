# OpenID Federation Demo

## セットアップ、ライブラリーインストール

```
mkdir split-oidc-federation && cd split-oidc-federation
npm init -y
npm pkg set type="module"
npm install express express-session openid-client jose
npm install -D typescript @types/express @types/express-session tsx
npx tsc --init
```

## OP・RPが直接連携（Trust Anchor、Intermediate Authorityなしの2階層）

### ターミナル1: OpenID Provider

```
npx tsx src/simple/op.ts
```

### ターミナル2: Relying Party

```
npx tsx src/simple/rp.ts
```

## Trust Anchor、Intermediate Authority、OP・RPが連携（3階層）

### ターミナル1: Trust Anchor

```
npx tsx src/standard/ta.ts
```

### ターミナル2: Intermediate Authority

```
npx tsx src/standard/ia.ts
```

### ターミナル3: OpenID Prodiver

```
npx tsx src/standard/op.ts
```

### ターミナル4: Relying Party

```
npx tsx src/standard/rp.ts
```
