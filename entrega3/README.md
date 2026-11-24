# Entrega 3 — Varredura de Portas e Serviços

* **Autores:** Adriano Santana Fonseca, Guilherme Lôbo Brayner e Luiz Gustavo Santana
* **Data:** 23/11/2026

---

## 1. Objetivo
Identificar quais serviços estão abertos (expostos) em um computador de testes, mapear os riscos associados a cada porta exposta e aplicar medidas de mitigação para reduzir a superfície de ataque do sistema.

---

## 2. Resumo Executivo
Foi utilizado o **Nmap** para realizar a varredura de portas e enumeração de serviços na máquina de testes:
* **Varredura local (`127.0.0.1`):** 29 portas abertas identificadas.
* **Varredura pela rede (`192.168.1.13`):** 4 portas expostas (`135`, `139`, `445` e `3306`).
* **Principais riscos críticos:** Banco de dados MySQL (`3306`) e compartilhamento de arquivos SMB (`445`) acessíveis pela rede local.
* **Mitigação:** Foram aplicadas três correções imediatas e validadas com uma nova varredura (detalhes na seção 7).

---

## 3. Ambiente e Escopo do Laboratório
O ambiente foi montado diretamente no computador pessoal com Windows, atuando simultaneamente como origem e alvo dos testes. Para fins de análise, foi instalado temporariamente um servidor OpenSSH.

| Item | Configuração / Regra |
| :--- | :--- |
| **Computador testado** | PC com Windows — IP `192.168.1.13` |
| **Ferramenta** | Nmap 7.993 |
| **Ambiente de execução** | Terminal do VS Code (PowerShell como Administrador) |
| **Escopo permitido** | Apenas `127.0.0.1` e `192.168.1.13` |
| **Escopo proibido** | Qualquer outro dispositivo, rede local externa, rede da faculdade ou internet |
| **Ações proibidas** | Negação de serviço (DoS), força bruta ou exploração de vulnerabilidades |
| **Autorização** | Proprietário do equipamento: `joaot` (23/11/2026) |

---

## 4. Comandos Utilizados

| Comando | Descrição |
| :--- | :--- |
| `nmap -sV -T3 127.0.0.1` | Identifica portas abertas e versões de serviços localmente em ritmo normal (`-T3`). |
| `nmap -p- -T3 127.0.0.1` | Varre todas as 65.535 portas TCP locais. |
| `nmap -sV -T3 192.168.1.13` | Verifica quais serviços estão expostos para outros dispositivos na rede local. |
| `nmap -p22 --script ssh-auth-methods 127.0.0.1` | Lista os métodos de autenticação habilitados no servidor SSH. |
| `Get-NetTCPConnection -State Listen ...` | Mapeia os processos e programas responsáveis por cada porta em escuta. |

> **Arquivos de Evidência:** As saídas dos testes foram salvas em `evidencia_nmap.txt` (via flag `-oN`) e `processos_portas.txt`.

---

## 5. Resultados da Varredura

### 5.1 Portas Expostas para a Rede (`192.168.1.13`)

| Porta | Protocolo | Serviço | Nível de Risco | Recomendação |
| :---: | :---: | :--- | :---: | :--- |
| **135** | TCP | RPC do Windows | Médio | Necessário para o sistema; bloquear acesso externo no firewall. |
| **139** | TCP | NetBIOS | Médio | Desativar o protocolo NetBIOS caso não seja utilizado. |
| **445** | TCP | SMB (Compartilhamento) | **Alto** | Desativar compartilhamentos desnecessários e bloquear no firewall. |
| **3306** | TCP | Banco de Dados MySQL | **Alto** | Restringir a conexões locais (`bind-address = 127.0.0.1`). |
| **22** | TCP | SSH (Temporário) | Médio | Manter desativado fora de uso; se ativo, autenticar apenas por chave. |

### 5.2 Portas Restritas ao Ambiente Local (`127.0.0.1`)
As demais portas identificadas no endereço de loopback não estão acessíveis pela rede e apresentam baixo risco. O mapeamento via PowerShell identificou os seguintes processos:
* **ASUS (Armoury Crate / ROG):** `1042`, `9012–9014`, `13030–13032`, `22112`, `50100`, `51100`
* **Logitech G HUB:** `9010`, `9180`, `45654`
* **Discord:** `6463`
* **VS Code:** `36635`, `45658`
* **Serviços do Windows:** `5040`, `7680` e faixa dinâmica `49664–49677`
* **Pendência (`27339`):** Associada ao processo `System`; necessita investigação posterior.

> **Nota técnica:** O Nmap atribuiu nomes genéricos (como `afrog` e `sdr`) com base apenas na porta padrão. A identificação real dos softwares foi confirmada pelo mapeamento de processos do sistema operacional.

---

## 6. Hardening do Servidor SSH
A análise inicial apontou algoritmos criptográficos seguros, porém com autenticação por senha ativada, expondo o serviço a ataques de força bruta. O arquivo `sshd_config` foi ajustado para endurecer o acesso:

```text
PasswordAuthentication no        # Desabilita login por senha
KbdInteractiveAuthentication no  # Desabilita autenticação interativa
PubkeyAuthentication yes         # Habilita exclusivamente chaves criptográficas
MaxAuthTries 3                   # Limita a 3 tentativas por conexão
AllowUsers joaot                 # Restringe o acesso apenas ao usuário autorizado