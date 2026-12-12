====================================================================
  FNS-Pack (Oficial) - Guia Rápido no microSD
  Criador: FNS Oficial (github.com/feliphexp)
====================================================================

1. SEGURANÇA ANTI-BAN E BOOT FORÇADO NA EMUMMC:
   - O Hekate PT-BR inicia automaticamente (autoboot=1) em
     "FNS - CFW emuMMC" com emummcforce=1 + cal0blank=1.
     Se a emuMMC não existir ou estiver desativada, o console
     NÃO entra na sysMMC por engano.
   - /exosphere.ini oculta o número de série (PRODINFO) na emuMMC
     e mantém a sysMMC intacta para uso legítimo no OFW.
   - /atmosphere/hosts/emummc.txt e default.txt bloqueiam todos os
     servidores Nintendo via DNS.MITM em qualquer sessão Atmosphère.
   - Use o homebrew "90DNS Tester" no Switch para validar que todos
     os domínios Nintendo aparecem como "blocked".

2. OPÇÕES DE BOOT NO HEKATE PT-BR (Segure [VOL-] no boot):
   - FNS - CFW emuMMC          : Boot automático forçado na emuMMC
                                 (com logo IA "FNS Pack").
   - FNS - CFW Fusee (23.6.0)  : Boot direto pelo fusee.bin oficial
                                 do Atmosphère 1.12.3 (exibe a logo
                                 IA "FNS Pack" embutida no package3
                                 logo após o Hekate fechar; ideal
                                 para HOS 23.6.0).
   - FNS - Sistema Original    : OFW limpo na sysMMC (online oficial).
   - Mais Configs (Outras opções de boot):
       * FNS - Android         : Switchroot Android (/switchroot/android/)
       * FNS - Linux           : Switchroot L4T Ubuntu (/switchroot/ubuntu/)
       * FNS - Lakka           : RetroArch Lakka (/lakka/boot/)
       * FNS - CFW sysMMC      : Apenas para manutenção avançada.

3. MENU HOME CARDSN​X + FNS UPDATER:
   - CardsNX já vem pré-instalado como interface do Menu Home
     (com suporte a PT-BR). Para alternar entre CardsNX e o Menu
     Original do Switch a qualquer momento, abra o "NXToggle" no
     Homebrew Menu.
   - FNS Updater já vem instalado em /switch/FNS-Updater/.

4. ATALHOS ÚTEIS NO SWITCH:
   - Homebrew Menu (Applet)    : Abra o Álbum normalmente.
   - Álbum Original            : Segure [R] ao abrir o Álbum.
   - Homebrew Menu (Full RAM)  : Segure [R] ao abrir qualquer jogo.
   - Ultrahand (Overlays)      : ZL + ZR + D-Pad Baixo.
   - Entrar no Hekate PT-BR    : Segure [VOL-] durante a logo FNS Pack.

5. SYSMODULES NO HOS 23.x (Economia de Memória):
   - Ativos no boot: nx-ovlloader (Ultrahand) e MissionControl.
   - Sob demanda (Ultrahand -> Sysmodules ou FNS Updater):
     sys-clk, sys-ftpd-light, SwitchPresence-Sys.
   - CardsNX Music inicia sob demanda sem consumir RAM no boot.
====================================================================
