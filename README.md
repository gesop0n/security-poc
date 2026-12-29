
### サーバー用の証明書

```
openssl req -x509 -newkey rsa:2048 \
  -keyout cert/server.key -out cert/server.crt \
  -days 30 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

### 攻撃者用の偽証明書

```
openssl req -x509 -newkey rsa:2048 \
  -keyout cert/mitm.key -out cert/mitm.crt \
  -days 30 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```
