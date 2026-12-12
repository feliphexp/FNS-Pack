<div align="center">
  <img src="assets/ai_fns_pack_splash.jpg" alt="FNS Pack Splash IA" width="520" style="border-radius: 16px;" />

  # FNS-Pack

  **Pacote CFW/Homebrew oficial da FNS Oficial para Nintendo Switch — baseado no Atmosphère 1.12.3, com Hekate/Nyx em Português (base CNX v6.5.5 sem marcas externas), boot forçado na emuMMC com padrões anti-ban, CardsNX, FNS Updater e logo IA "FNS Pack" no boot.**

  ![Atmosphère](https://img.shields.io/badge/Atmosphère-1.12.3-7C3AED?style=for-the-badge)
  ![Hekate PT-BR](https://img.shields.io/badge/Hekate_&_Nyx_PT--BR-v6.5.5_/_v1.9.5-9333EA?style=for-the-badge)
  ![CardsNX](https://img.shields.io/badge/Home_Menu-CardsNX_v2.2-A855F7?style=for-the-badge)
  ![License](https://img.shields.io/badge/License-GPL--3.0-6D28D9?style=for-the-badge)

</div>

---

## Destaques do FNS-Pack

1. **Segurança Anti-Ban e Boot Forçado na emuMMC:**
   - **`autoboot=1` + `emummcforce=1` + `cal0blank=1`** em [`hekate_ipl.ini`](overlay_sd/bootloader/hekate_ipl.ini): inicia automaticamente na **emuMMC**; se a emuMMC estiver ausente ou desativada, o Hekate recusa iniciar a sysMMC por acidente.
   - **`exosphere.ini`** oculta o número de série (`PRODINFO`) na emuMMC (`blank_prodinfo_emummc=1`) e preserva a `sysMMC` limpa (`blank_prodinfo_sysmmc=0`) para o modo **Sistema Original (OFW)**.
   - **`DNS.MITM` duplo** (`atmosphere/hosts/emummc.txt` + `atmosphere/hosts/default.txt`): bloqueia todos os servidores Nintendo em **qualquer** sessão sob Atmosphère, enquanto `FNS - Sistema Original` (`stock=1`) não carrega Atmosphère e segue livre para uso online legítimo.
   - **90DNS Testing Utility** já incluído para validar no próprio Switch que todos os servidores Nintendo aparecem como **`blocked`**.
   - Entrada avançada `CFW sysMMC` e opções **L4T** (**Android**, **Linux / Ubuntu** e **Lakka**) organizadas em `bootloader/ini/` (*Mais Configs* / Outras opções de boot), com ícones Midnight Violet próprios e retorno automático ao Hekate (`r2p_action=self`).
2. **Hekate & Nyx em Português (PT-BR) — 100% Visual FNS Pack:**
   - Utiliza exclusivamente os binários open-source do **Hekate v6.5.5 + Nyx v1.9.5 em Português** (`bootloader/sys/*` + `update.bin`) via **allowlist estrita** (nenhum patch, logo, fundo ou arquivo extra externo é copiado).
   - **100% das logos, ícones e fundo** foram substituídos pela identidade **Midnight Violet** com wallpaper IA (`1280×720`) e ícones `192×192` 32-bit BGRA.
3. **Logo Gerada por IA "FNS Pack" no Boot (Hekate + Pós-Hekate):**
   - Exibida no boot do Hekate (`bootloader/bootlogo.bmp` e `bootloader/res/bootlogo_fns.bmp`).
   - Injetada automaticamente no slot oficial de splash (`0x400000..0x7C0000`) do **`atmosphere/package3`** — exibida logo após o Hekate fechar ao iniciar a emuMMC via `fusee.bin`, preservando **100%** do cabeçalho `PK31`/`FSS0` e o SHA-256 idêntico entre `package3/fusee` e `bootloader/payloads/fusee.bin`.
4. **CardsNX + NXToggle + FNS Updater Pré-Instalados:**
   - **CardsNX v2.2** pré-configurado como Menu Home customizado (com suporte PT-BR, pastas, modo grade e música sob demanda sem consumir RAM no boot) + **NXToggle** para alternar com o menu original quando quiser.
   - **FNS Updater** + toda a suíte **FNS Oficial** (`FNS-Doctor`, `FNS-Album`, `FNS-DVR`, `FNS-TV`, `FNS-Deck`, `SwitchPresence-OVL`).

---

## Compatibilidade (HOS 23.6.0 & Hekate PT-BR)

| Componente | Versão Atual | HOS Suportado | Observação |
| --- | --- | --- | --- |
| **Atmosphère** | `1.12.3` | até **23.6.0** | Inclui `hbl 2.4.5`, `hbmenu 3.6.1`, `Daybreak` + splash IA embutido |
| **Hekate / Nyx PT-BR** | `v6.5.5` / `v1.9.5` | até **23.5.0** | Atualiza `payload.bin`, `bootloader/update.bin` e `atmosphere/reboot_payload.bin` |

> **Nota sobre HOS 23.6.0:**
> - **`FNS - CFW emuMMC`** *(autoboot padrão)*: força a entrada na emuMMC via `pkg3=` (`emummcforce=1` + `cal0blank=1`) para HOS até `23.5.0`.
> - **`FNS - CFW Fusee (23.6.0)`**: inicia o `fusee.bin` oficial do Atmosphère `1.12.3` (suporte nativo a **HOS 23.6.0**) exibindo a logo IA **"FNS Pack"** embutida no `package3` logo após o Hekate fechar. *(Dica: garanta que sua emuMMC esteja criada e ativa em `/emuMMC/emummc.ini` antes de usar o boot via Fusee).*

---

## Como Construir Localmente

Requisitos: **Python 3.10+** (zero dependências externas para o build; `Pillow` é opcional apenas para regenerar BMPs em `assets/generate_visuals.py`).

```bash
# Atalho 1-clique no Windows (gera dist/*.zip, .sha256, .manifest.json e dist/sd_root/)
build_pack.bat

# Build completo padrão
python scripts/build_pack.py --profile completo --keep-staging

# Build com seus .nro/.zip compilados localmente no workspace
python scripts/build_pack.py --profile completo --local-fns --keep-staging

# Build essencial (Atmosphère + Hekate PT-BR + CardsNX + 90DNS Tester + Ultrahand + FNS Updater/Doctor + JKSV)
python scripts/build_pack.py --profile essencial

# Rebuild reproduzível offline a partir de um manifesto já gerado
python scripts/build_pack.py --profile completo --lock-manifest dist/FNS-Pack-1.0.0-AMS-1.12.3.manifest.json

# Testes unitários e auditoria manual
python -m unittest discover -s tests -v
python scripts/verify_pack.py dist/FNS-Pack-1.0.0-AMS-1.12.3.zip
```

---

## Como Instalar no microSD

1. **Faça backup** das suas pastas pessoais caso já use CFW (o FNS-Pack **nunca** inclui nem sobrescreve `emuMMC/`, `Nintendo/`, `JKSV/` ou saves).
2. Extraia `FNS-Pack-<versão>.zip` na **raiz do microSD** (formatado em **FAT32**), substituindo os arquivos de sistema quando solicitado.
3. Ao ligar o Switch:
   - O **Hekate PT-BR** exibe a logo IA **"FNS Pack"** e inicia automaticamente a **emuMMC** (`autoboot=1` + `emummcforce=1`).
   - Para abrir o menu **Hekate PT-BR** (com tema e wallpaper IA Midnight Violet), basta segurar **`[VOL-]`** durante a logo.
4. No Switch, verifique:
   - **Configurações do Console → Console:** a versão deve terminar com **`|E`** (ex: `23.5.0|AMS 1.12.3|E`).
   - Abra o **90DNS Tester** no Homebrew Menu para confirmar que todos os domínios Nintendo estão **`blocked`**.
   - Para alternar entre **CardsNX** e o menu original do Switch, abra o **NXToggle**.

---

## Aviso sobre Segurança Anti-Ban

Nenhuma solução de software pode oferecer garantia absoluta de 0% contra banimento. O **FNS-Pack** aplica todas as camadas recomendadas pela comunidade open-source (**emuMMC forçada** + **Exosphere `blank_prodinfo_emummc=1`** + **`cal0blank=1`** + **`DNS.MITM`** em `emummc.txt` e `default.txt` + **sysMMC/OFW isolada e limpa** + **90DNS Tester**), além de manter uma política 100% open-source limpa (sem chaves proprietárias, dumps de firmware ou patches de assinatura/pirataria).

---

## Licença

Distribuído sob a licença **GPL-3.0** (veja [LICENSE](LICENSE)). Cada componente empacotado mantém sua licença open-source original.
