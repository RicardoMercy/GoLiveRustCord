# GoLive RustCord

Bypass do Go Live para RustCord no Windows, usando WireSock.

## Download

- **Instalador:** [GoLiveRustCord-Setup.exe](https://github.com/RicardoMercy/GoLiveRustCord/releases/latest/download/GoLiveRustCord-Setup.exe) — instalador escuro por usuário, registra o serviço sob demanda (evita pedir permissão de administrador ao ligar o túnel), instala ou atualiza automaticamente para a versão mais recente do WireSock SDK, permite escolher a pasta de instalação e a pasta de dados, cria atalho no Menu Iniciar e desinstala sem deixar rastros pelas Configurações do Windows.

> `goliverustcord-update.bin` e `update.json` no GitHub Releases são apenas arquivos internos usados pela atualização em 1 clique dentro do programa — sempre baixe o `GoLiveRustCord-Setup.exe`.

## O que faz

- Direciona apenas o `rustcord.exe` pelo WireSock; o resto do PC continua na conexão direta.
- Troca de rota automaticamente (sem pedir permissão de admin de novo) em picos de ping de voz, quedas repetidas, falha de handshake ou stream travada.
- **Modo Adaptativo automático:** após o vídeo começar a fluir, pausa o túnel em standby (ping direto do Brasil) mantendo o serviço pronto — se a operadora congelar o vídeo até no meio da live, religa automaticamente sem pedir permissão de novo (com opção discreta **Forçar túnel contínuo** em **Configurações → Geral**).
- Atualiza em 1 clique em **Configurações → Atualizações** com verificação SHA-256.
- Copia o log de diagnóstico sanitizado com um clique (**Copiar Log** ou menu da bandeja).

## Compilar do código-fonte

Requer Windows, Rust (MSVC) e o Windows 10/11 SDK (`rc.exe` é detectado automaticamente). O Inno Setup 6.7+ é opcional para compilar `installer/GoLiveRustCord.iss`.

Para gerar o instalador, o payload de atualização e o `update.json`:

```powershell
.\scripts\release.ps1 -Notes "Notas da versão"
```

## Flags de CLI

- `--status` — mostra RustCord, WireSock SDK, rotas e telemetria detectados
- `--diagnose` — imprime o relatório completo de diagnóstico (sanitizado)
- `--preview-config` — mostra o `wiresock-rustcord.conf` gerado (chaves ocultadas)
- `--probe-routes` — testa latência ICMP nativa em todas as rotas
- `--check-update` — verifica o `update.json` no GitHub Releases
- `--start-minimized` — inicia minimizado na bandeja do sistema

## Desinstalação

Remova **GoLive RustCord** em **Configurações → Aplicativos instalados**. O desinstalador remove o programa, atalhos, pasta de dados (padrão ou personalizada), arquivos temporários e chaves de registro sem deixar rastros.

## Licença

GPL-3.0-or-later — veja [LICENSE](LICENSE).
