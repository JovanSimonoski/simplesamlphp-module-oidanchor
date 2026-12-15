# Certificates

The `http-proxy` service serves HTTPS with the development certificate for
`*.local.stack-dev.cirrusidentity.com` that ships in the
`cirrusid/simplesamlphp` image. **It is for development only: its private key
is public.** Never use it anywhere else.

The certificate and key are not kept in the repository. Copy them into this
directory before the first `docker compose up`, and again when they expire
(every 90 days):

```bash
cd docker/nginx-certs
docker pull cirrusid/simplesamlphp:latest
docker run --rm -v "$PWD:/opt/tmp/certs" cirrusid/simplesamlphp /bin/bash -c \
'cp /etc/ssl/certs/${APACHE_CERT_NAME}.pem /opt/tmp/certs/default.crt &&
cp /etc/ssl/private/${APACHE_CERT_NAME}.key /opt/tmp/certs/default.key &&
openssl x509 -noout -enddate -in /opt/tmp/certs/default.crt > /opt/tmp/certs/expiration'
```

The file `expiration` records when the copied certificate expires.
