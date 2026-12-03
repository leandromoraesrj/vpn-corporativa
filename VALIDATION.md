# Registro de validação

## Versão 1.1.7 — 02/12/2026

- Correções da revisão independente incluem: elegibilidade e confirmação de
  rotação, concorrência durante troca/rollback DNS, TLS contado uma vez, rota
  isolada de sonda e primeira configuração com campos NUL reais.
- A janela GTK instalada anterior foi observada diretamente: dois painéis
  preservados, legendas ausentes e controles coerentes com as VPNs ativas.
- O diálogo atualizado foi renderizado com dados fictícios e cancelado sem
  mutação. Confirmar/cancelar e configuração alterada também foram exercitados
  isoladamente. A recuperação DNS não foi provocada no sistema real.
- Revisão independente do conjunto desde 1.1.3 e reconferência das sete
  correções concluídas. 242 testes completos aprovados; recuperação DNS e
  provisionamento foram exercitados isoladamente, sem alterar VPNs reais.

## Versão 1.1.6 — 02/12/2026

- 233 testes aprovados, incluindo falha isolada de uma sonda, indisponibilidade
  dos dois destinos e execução concorrente sem usar o peer do F5.
- A oscilação anterior foi reproduzida com duas VPNs ativas: o antigo alvo
  `1.1.1.1` foi roteado pelo F5 e falhou em três de seis sondagens, enquanto
  outro destino externo respondeu às seis. Nenhuma rota foi alterada.
- A nova implementação foi ensaiada na mesma topologia, com os dois túneis
  preservados. Sintaxe Python/Bash, manifesto e diff validados.

## Versão 1.1.5 — 02/12/2026

- 230 testes aprovados, incluindo rejeição de CA sem confiança prévia,
  remoção da raiz existente, PEM inválido, link simbólico, preservação do pin
  e transporte selado do bundle até o consumidor simulado do openfortivpn.
- Sintaxe Python em memória, Bash e conferência do diff aprovadas.
- Observação TLS real com o hostname do certificado e a cadeia suplementar
  retornou CA válida, nome válido, pin correspondente, validade aprovada,
  zero avisos e nenhum fallback. Não houve autenticação ou reconexão de VPN
  nesse teste.
- Instalação 1.1.5 conferida contra o fonte, incluindo o bundle suplementar e
  permissões dos helpers. O relatório novo do botão de diagnóstico confirmou
  CA válida, hostname válido, pin correspondente e ausência de fallback/avisos
  TLS. Os três avisos remanescentes se referiam à VPN principal desconectada
  e a testes ignorados nesse estado; não eram avisos de certificado.
- Em validação posterior, a VPN principal autenticou e abriu o túnel com split
  tunneling, coexistindo com o F5. O novo diagnóstico completo retornou zero
  falhas e zero avisos, incluindo o certificado.

## Versão 1.1.4 — 02/12/2026

- 221 testes automatizados aprovados, incluindo recuperação de DNS residual,
  bloqueio com VPN ativa ou cliente iniciando, preservação de DNS personalizado,
  alterações concorrentes, rollback e verificação de DNS em contêineres.
- Sintaxe Python e Bash validada sem geração de bytecode.
- A recuperação real de DNS no host e a renovação do DNS dos contêineres foram
  verificadas; o catálogo de modelos voltou a responder por HTTPS.
- A recuperação automática usa cenários isolados; não foi provocada uma nova
  falha no DNS real nem conectada uma VPN para reproduzir a interrupção.
- A interface existente continua acionando o mesmo helper privilegiado pelo
  botão **Executar diagnóstico geral**. O reparo não reinicia contêineres.

## Versão 1.1.3 — 09/08/2026

### Validação isolada

- 202 testes automatizados do pacote executados; a validação fica integralmente
  verde com todos os arquivos da release adicionados ao Git.
- Compilação dos módulos Python aprovada.
- Sintaxe dos scripts Bash aprovada.
- Detecção da interface testada com comando `ip` simulado.
- Cenário com PPP preexistente aprovado: a interface antiga é ignorada.
- Cenário com PPP preexistente e uma nova PPP aprovado: a nova é selecionada.
- Validações de porta, rotas, hosts, permissões e IPv4 aprovadas.
- Paridade do parser estrutural, cancelamento da reconexão durante backoff,
  semântica TLS do cliente suportado e critérios da interface secundária
  aprovados em testes isolados.

Comando dos testes:

```bash
python3 -m unittest discover -s tests -v
```

### Validação manual informada

O layout e as funcionalidades foram validados manualmente no Linux Mint, com
desktop Cinnamon em sessão X11. Foram confirmados conexão, desconexão, split
tunneling, Internet, LAN, Docker, Tailscale e coexistência com a VPN secundária.
Nenhum novo problema foi relatado após a validação final.

### Limites da validação

- Os testes automatizados usam comandos simulados e arquivos temporários.
- Eles não conectam ao servidor corporativo e não alteram rotas reais.
- Mudanças em Linux, GTK, `openfortivpn`, firewall ou topologia exigem nova
  validação prática.
- Outras distribuições Linux ainda não foram validadas; o instalador foi
  validado somente no contexto Debian/Ubuntu com `apt`.
- Windows e macOS não são suportados.
- Sessões Wayland não foram validadas.
- Diferentes resoluções, escalas DPI e ambientes gráficos ainda precisam de
  testes adicionais.
- Não há alegação de compatibilidade universal com Linux.

## Procedimento recomendado após mudanças futuras

1. Executar testes automatizados e validações de sintaxe.
2. Instalar pelo `install.sh`.
3. Confirmar que a aplicação inicia desconectada.
4. Testar conexão e desconexão.
5. Confirmar `/run/vpn/interface` durante a conexão.
6. Confirmar que a rota padrão não usa a PPP corporativa.
7. Testar Internet, LAN, Docker, Tailscale e outros túneis ativos.
8. Executar `~/.local/share/vpn/auditar_vpn.sh`.

## Bandeja e painel

- o ícone da bandeja representa independentemente as duas VPNs;
- os itens do menu alternam conexão/autenticação e acompanham os botões do painel;
- abrir o painel pelo tray repete o teste de integridade e traz a janela para
  frente sem mantê-la sempre sobreposta.
