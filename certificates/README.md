# Cadeia suplementar da VPN

`letsencrypt-yr-chain.pem` contém certificados públicos da Let’s Encrypt:

- YR2: https://letsencrypt.org/certs/gen-y/int-yr2.pem
- Root YR assinada por ISRG Root X1:
  https://letsencrypt.org/certs/gen-y/root-yr-by-x1.pem

Fonte: https://letsencrypt.org/certificates/

São intermediários para construção da cadeia, não novas âncoras de confiança.
Antes de usá-los, o aplicativo valida cada certificado contra as raízes atuais
do sistema. Se a validação falhar, a cadeia suplementar é rejeitada. Nenhum
certificado é instalado no repositório global de CAs do Linux.

O instalador mantém esta cadeia sob controle de root. Conexão e diagnóstico
usam a mesma composição de raízes do sistema e intermediários verificados.
O bundle da conexão é transportado por um descritor de memória selado; não há
download de certificados durante uma conexão ou diagnóstico.
