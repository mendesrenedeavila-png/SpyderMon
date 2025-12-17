# 📖 Cage - Manual do Usuário

> Manual completo para uso do Cage - Advanced Process Monitor & Analyzer

---

## 📋 Índice

1. [Introdução](#introdução)
2. [Começando](#começando)
3. [Monitoramento de Processos](#monitoramento-de-processos)
4. [Análise PE](#análise-pe)
5. [Engenharia Reversa](#engenharia-reversa)
6. [Monitor de Janelas](#monitor-de-janelas)
7. [Geração de Relatórios](#geração-de-relatórios)
8. [Interpretação de Dados](#interpretação-de-dados)
9. [Referência de Atalhos](#referência-de-atalhos)
10. [Solução de Problemas](#solução-de-problemas)

---

## Introdução

**Cage** é uma ferramenta avançada para monitoramento de processos e análise de malware no Windows. Ela fornece:

- Monitoramento em tempo real (CPU, memória, rede, I/O)
- Análise estática de arquivos PE (executáveis)
- Ferramentas de engenharia reversa
- Detecção de comportamentos suspeitos
- Monitor de janelas para automação

---

## Começando

### Requisitos

| Requisito | Versão |
|-----------|--------|
| Windows | 10/11 |
| Python | 3.10+ |
| Memória RAM | 4GB+ recomendado |

### Instalação de Dependências

```bash
# Dependências básicas
pip install PyQt6 psutil pefile loguru

# Para recursos de engenharia reversa
pip install capstone

# Opcionais
pip install frida frida-tools  # API hooking
pip install reportlab          # Relatórios PDF
pip install Pillow              # Screenshots
pip install unicorn             # Emulação de shellcode
```

### Iniciando o Cage

```bash
cage
# ou
python -m cage
```

---

## Monitoramento de Processos

### Selecionando um Executável

1. Clique em **"Browse..."** ou arraste um arquivo para o seletor
2. Formatos suportados: `.exe`, `.dll`, `.sys`

### Controles de Processo

| Botão | Função |
|-------|--------|
| ▶ Start | Inicia o processo e monitoramento |
| ⏸ Pause | Pausa/suspende o processo |
| ⏹ Stop | Encerra o processo |

### Abas de Monitoramento

#### 🏠 Overview (Visão Geral)
Dashboard consolidado com estatísticas principais:
- CPU atual e memória
- Conexões de rede ativas
- Arquivos abertos
- Score de risco

#### 📋 Logs
Saída em tempo real do processo:
- **stdout** - Saída padrão
- **stderr** - Erros (destacados em vermelho)
- Timestamps para cada linha

#### 📊 Metrics (Métricas)
Gráficos em tempo real:
- **CPU%** - Uso do processador
- **Memory MB** - Consumo de RAM
- **Threads** - Contagem de threads
- **I/O KB/s** - Leitura/escrita em disco
- **Network KB/s** - Tráfego de rede

#### 🌐 Network (Rede)
Conexões de rede ativas:
- Endereço local e remoto
- Porta e protocolo
- Estado da conexão (ESTABLISHED, LISTEN, etc.)
- Detecção de serviços conhecidos

#### 📂 Files (Arquivos)
Arquivos acessados pelo processo:
- Caminho completo
- Tipo de acesso (leitura/escrita)
- Timestamp de acesso

#### 🧠 Memory (Memória)
Strings extraídas da memória do processo:
- URLs detectadas
- Caminhos de arquivo
- Endereços IP
- Queries SQL
- Chaves de registro

---

## Análise PE

A análise PE examina executáveis Windows sem executá-los.

### Seções de Análise

#### 📊 Informações Gerais
- **Hashes**: MD5, SHA1, SHA256, ImpHash
- **Tipo**: EXE/DLL, 32/64 bits
- **Compilação**: Data e hora
- **Subsistema**: Console/GUI

#### 🛡️ Recursos de Segurança

| Recurso | Descrição | Risco se Ausente |
|---------|-----------|------------------|
| ASLR | Randomização de endereços | Ataques de exploração |
| DEP/NX | Prevenção de execução de dados | Execução de shellcode |
| CFG | Control Flow Guard | Ataques ROP |
| Authenticode | Assinatura digital | Código não confiável |

#### 📦 Imports/Exports
Lista de APIs importadas com categorização:
- 🔴 APIs suspeitas (injeção, persistência)
- 🟡 APIs potencialmente perigosas
- 🟢 APIs normais

#### 📐 Sections (Seções)
Análise de seções do PE:
- **Nome**: Nomes suspeitos indicam packers
- **Entropia**: > 7.0 indica compactação/criptografia
- **Flags**: RWX é suspeito (código auto-modificável)

---

## Engenharia Reversa

O Cage inclui um conjunto completo de ferramentas de engenharia reversa para análise de malware.

### 🔒 Detector de Packers

Identifica executáveis empacotados ou protegidos.

**Como Usar:**
1. Carregue um arquivo PE
2. Navegue para a aba "Reverse Engineering"
3. A análise de packer é automática

**Packers Suportados:**
UPX, ASPack, Themida, VMProtect, MPRESS, PECompact, Enigma, Obsidium, Armadillo, ExeCryptor, Petite, FSG, MEW, NsPack, ConfuserEx, .NET Reactor

**Interpretar Resultados:**

| Confiança | Significado | Ação |
|-----------|-------------|------|
| 80-100% | Packer identificado com certeza | Use o "Unpacker hint" |
| 50-80% | Provavelmente empacotado | Verifique manualmente |
| 0-50% | Incerto | Pode ser falso positivo |

**Indicadores de Packing:**
- Entropia > 7.0 em seções executáveis
- Nomes de seção incomuns (UPX0, .aspack, .themida)
- Entry point fora da primeira seção
- Poucos imports (apenas LoadLibrary/GetProcAddress)

---

### 🔧 Disassembler

Visualizador de código assembly x86/x64 com syntax highlighting.

**Como Usar:**
1. Carregue um arquivo PE
2. Navegue para "Disassembly"
3. Use "Go to" para navegar por endereço
4. Use busca para encontrar instruções

**Cores das Instruções:**

| Cor | Tipo | Exemplo |
|-----|------|---------|
| 🟢 Ciano | Chamadas | `call sub_401000` |
| 🟣 Roxo | Saltos | `jmp`, `je`, `jne` |
| 🔴 Vermelho | Retornos | `ret`, `retn` |
| 🟡 Amarelo | Movimentação | `mov`, `lea` |
| 🟠 Laranja | Suspeitas | `int 3`, `rdtsc` |

**Padrões Suspeitos Detectados:**
- `PUSHAD/POPAD` - Comum em packers
- `INT 3` / `INT 0x2D` - Anti-debug
- `RDTSC` - Timing check
- `CPUID` - Detecção de VM
- `SYSCALL/SYSENTER` - Chamadas diretas ao kernel

---

### 🛡️ Analisador Anti-Debug/Anti-VM

Detecta técnicas de evasão de análise.

**Categorias de Técnicas:**

| Categoria | Exemplos | Risco |
|-----------|----------|-------|
| Anti-Debug | IsDebuggerPresent, timing checks, PEB flags | Alto |
| Anti-VM | VMware/VirtualBox detection, CPUID checks | Médio |
| Anti-Sandbox | Cuckoo/Sandboxie detection | Médio |

**Interpretar Score de Risco:**

| Score | Nível | Significado | Ação |
|-------|-------|-------------|------|
| 0-30 | Baixo | Poucas técnicas | Análise padrão |
| 31-60 | Médio | Evasão moderada | Use ScyllaHide |
| 61-100 | Alto | Malware evasivo | Máquina física |

**MITRE ATT&CK Mapping:**
- **T1622** - Debugger Evasion
- **T1497.001** - System Checks
- **T1497.002** - User Activity Based Checks
- **T1497.003** - Time Based Evasion

---

### 🔓 String Decoder (Deofuscador)

Detecta e decodifica strings ofuscadas.

**Algoritmos Suportados:**
- Base64 / Base32
- XOR (single-byte, multi-byte, rolling)
- RC4
- ROT13
- Hex strings
- URL encoding
- Unicode escape

**Como Usar:**
```python
from cage.utils.string_decoder import StringDecoder

decoder = StringDecoder()

# Auto-detectar encoding
results = decoder.auto_decode(obfuscated_data)

# Brute-force XOR
candidates = decoder.bruteforce_xor_single(data)
for c in candidates:
    print(f"Key: {c.key.hex()} - Score: {c.score}")
```

**Interpretar Resultados:**
- **Confidence > 0.8**: Muito provável que está correto
- **Confidence 0.5-0.8**: Revisar manualmente
- **Confidence < 0.5**: Possível falso positivo

---

### 💻 Emulador de Shellcode

Emula shellcode x86/x64 usando Unicorn Engine.

**Requisito:** `pip install unicorn`

**Como Usar:**
```python
from cage.utils.shellcode_emulator import ShellcodeEmulator

emu = ShellcodeEmulator(mode='x64')
emu.load_shellcode(shellcode_bytes)
result = emu.run(max_instructions=10000)

# Ver APIs chamadas
for api in result.api_calls:
    print(f"API: {api}")

# Ver payloads extraídos
for payload in result.extracted_payloads:
    print(f"Payload: {payload.payload_type}")
```

**Funcionalidades:**
- Emulação passo-a-passo
- Hooking de APIs (VirtualAlloc, LoadLibrary, etc.)
- Extração de payloads decodificados
- Tracking de escrita em memória

---

### 📊 Analisador de CFG (Control Flow Graph)

Constrói e analisa o grafo de fluxo de controle.

**Como Usar:**
```python
from cage.utils.cfg_analyzer import CFGAnalyzer

analyzer = CFGAnalyzer(arch='x64')
result = analyzer.analyze(code_bytes, base_address=0x401000)

print(f"Blocks: {result.block_count}")
print(f"Loops: {result.loop_count}")
print(f"Complexity: {result.complexity}")

# Exportar como DOT (Graphviz)
dot = result.to_dot()
```

**Interpretar Resultados:**

| Métrica | Significado |
|---------|-------------|
| Cyclomatic Complexity | Número de caminhos independentes |
| Loop Count | Quantidade de loops detectados |
| Block Count | Número de blocos básicos |

**Indicadores de Ofuscação:**
- Alta complexidade ciclomática (>50)
- Muitos blocos pequenos (avg < 3 instruções)
- Blocos com muitos predecessores (>5)
- Código inalcançável

---

### 🔍 Analisador de Imports Dinâmicos

Detecta API hashing e resolve imports escondidos.

**Algoritmos de Hash Suportados:**
- ROR13 (Metasploit)
- DJB2
- SDBM
- CRC32
- FNV1a

**Como Usar:**
```python
from cage.utils.dynamic_imports import DynamicImportAnalyzer

analyzer = DynamicImportAnalyzer()
result = analyzer.analyze(code_bytes)

for api in result.resolved_apis:
    print(f"0x{api.hash_value:08X} -> {api.dll_name}!{api.api_name}")
```

**Interpretar Resultados:**
- APIs resolvidas são mostradas com nome da DLL
- Padrões suspeitos são destacados:
  - VirtualAlloc + CreateThread = Shellcode execution
  - WriteProcessMemory + CreateRemoteThread = Injection

---

### 📦 Extrator de Configurações de Malware

Extrai configurações de famílias de malware conhecidas.

**Famílias Suportadas:**
- Cobalt Strike
- Metasploit
- njRAT
- Remcos
- AsyncRAT
- Agent Tesla
- TrickBot
- Emotet
- QakBot

**Como Usar:**
```python
from cage.utils.config_extractor import ConfigExtractor

extractor = ConfigExtractor()
result = extractor.extract("sample.exe")

if result.configs:
    config = result.configs[0]
    print(f"Family: {config.family.value}")
    for c2 in config.c2_servers:
        print(f"  C2: {c2}")
```

**Dados Extraídos:**
- Servidores C2 (IP/porta)
- Mutex
- Chaves de criptografia
- Campaign ID / Botnet ID
- User-Agent
- Credenciais SMTP/FTP (para stealers)

**IOCs Extraídos:**
- URLs
- Endereços IP
- Domínios suspeitos
- Emails
- Endereços Bitcoin

---

### 📋 Analisador de Recursos PE Avançado

Análise profunda de recursos embutidos em executáveis.

**Como Usar:**
```python
from cage.utils.resource_analyzer import ResourceAnalyzer

analyzer = ResourceAnalyzer()
result = analyzer.analyze("sample.exe")

# Ver recursos
for res in result.resources:
    print(f"{res.type_name}: {res.size} bytes (entropy: {res.entropy:.2f})")

# PEs aninhados
for nested in result.nested_pes:
    print(f"Embedded PE: {nested.hash_md5}")
```

**Interpretar Resultados:**

| Indicador | Significado |
|-----------|-------------|
| PE aninhado | Dropper behavior |
| Alta entropia em RCDATA | Payload criptografado |
| Versão info alterada | Possível mascaramento |

---

### 🔎 Identificador de Funções (FLIRT-like)

Reconhece funções de biblioteca por assinatura.

**Bibliotecas Suportadas:**
- CRT (memcpy, strlen, strcmp, etc.)
- Crypto (MD5, SHA1, RC4, AES)
- Compression (zlib, LZ4)

**Como Usar:**
```python
from cage.utils.function_identifier import FunctionIdentifier

identifier = FunctionIdentifier(arch='x86')
result = identifier.identify(code_bytes, base_address=0x401000)

for func in result.identified:
    print(f"0x{func.address:08X}: {func.library}!{func.name}")
```

---

### 📝 Patch Diffing

Compara duas versões de um executável para identificar mudanças.

**Como Usar:**
```python
from cage.utils.patch_differ import PatchDiffer

differ = PatchDiffer()
result = differ.diff("old.exe", "new.exe")

print(f"Functions modified: {result.functions_modified}")
print(f"Imports added: {result.statistics['imports_added']}")

# Ver implicações de segurança
for imp in result.security_implications:
    print(imp)
```

**Mudanças Detectadas:**
- Seções adicionadas/removidas/modificadas
- Funções adicionadas/removidas/modificadas
- Imports adicionados/removidos
- Strings adicionadas/removidas
- Mudanças de header (ASLR, DEP, entry point)

---

### 🧩 Decompiler Básico

Converte assembly em pseudo-código C-like.

**Como Usar:**
```python
from cage.utils.decompiler import BasicDecompiler

decompiler = BasicDecompiler(arch='x64')
result = decompiler.decompile(code_bytes, base_address=0x401000)

for func in result.functions:
    print(func.get_code())
```

**Exemplo de Saída:**
```c
QWORD sub_401000(QWORD param1, QWORD param2)
{
    QWORD local_8;
    
    rax = rcx;
    rcx = rcx + rdx;
    result = 0x76001000();
    return result;
}
```

**Limitações:**
- Decompilação simplificada
- Não reconstrói estruturas complexas
- Para análise completa, use Ghidra/IDA

---

## Monitor de Janelas

### Propósito
Rastreia todas as janelas e popups criados pelo processo para facilitar automação de UI.

### Como Usar

1. Inicie o processo no Cage
2. Navegue para a aba de Windows
3. Clique em "Refresh" ou habilite "Auto Refresh"
4. Explore a árvore de janelas

### Hierarquia de Janelas

```
🪟 MainWindow - Janela principal
   ├── 📦 Dialog - Caixas de diálogo
   ├── 💬 Popup - Menus e popups
   └── Controles
       ├── Button - Botões
       ├── Edit - Campos de texto
       ├── ComboBox - Listas suspensas
       ├── ListView - Listas
       └── ...
```

### Dados de Controles

| Campo | Descrição | Uso para Automação |
|-------|-----------|-------------------|
| HWND | Handle da janela | Identificação única |
| Control ID | ID do controle | SendMessage/PostMessage |
| Title/Text | Texto do controle | Identificação visual |
| Center Point | Coordenadas centrais | click() com pyautogui |
| Relative Rect | Posição relativa | Offset da janela pai |

### Exportação para Automação

#### Export Log (JSON completo)
```json
{
  "windows": [...],
  "events": [...],
  "current_windows": [...]
}
```

#### Export for Automation (Dados otimizados)
```json
{
  "windows": [
    {
      "title": "Save As",
      "controls": {
        "Button": [
          {
            "automation_id": "title_Save",
            "center": [450, 320],
            "enabled": true
          }
        ]
      }
    }
  ]
}
```

### Exemplo de Automação

```python
import pyautogui
import json

# Carregar dados exportados
with open("automation_1234.json") as f:
    data = json.load(f)

# Encontrar botão "Save"
for window in data["windows"]:
    if "Save As" in window["title"]:
        for button in window["controls"].get("Button", []):
            if "Save" in button.get("title", ""):
                # Clicar no botão
                x, y = button["center"]
                pyautogui.click(x, y)
                break
```

### Eventos de Janela

| Evento | Descrição |
|--------|-----------|
| OPENED | Janela foi criada |
| CLOSED | Janela foi fechada |
| FOCUSED | Janela recebeu foco |

---

## Geração de Relatórios

### Formatos Disponíveis

| Formato | Uso | Menu |
|---------|-----|------|
| JSON | Processamento automatizado | File → Export JSON |
| PDF | Relatórios profissionais | File → Export PDF |
| YARA | Regras de detecção | File → Export YARA |

### Localização dos Arquivos

```
%USERPROFILE%\Documents\Cage\
├── logs\           # Logs de sessão
├── reports\        # Relatórios exportados
├── screenshots\    # Capturas de tela
└── window_logs\    # Logs de janelas
```

---

## Interpretação de Dados

### Entropia

| Valor | Significado |
|-------|-------------|
| 0-4 | Dados estruturados (texto, código) |
| 4-6 | Dados normais |
| 6-7 | Possivelmente compactado |
| 7-8 | Provavelmente criptografado/empacotado |

### Score de Risco

O score de risco (0-100) é calculado baseado em:
- APIs suspeitas importadas
- Técnicas anti-análise detectadas
- Anomalias no PE (entropia, seções RWX)
- Comportamento em runtime

### Conexões de Rede

| Estado | Significado |
|--------|-------------|
| LISTEN | Aguardando conexões |
| ESTABLISHED | Conexão ativa |
| TIME_WAIT | Conexão fechando |
| CLOSE_WAIT | Esperando fechamento |

---

## Referência de Atalhos

| Atalho | Ação |
|--------|------|
| Ctrl+O | Abrir executável |
| Ctrl+Q | Sair |
| F1 | Ajuda |
| F5 | Iniciar processo |
| F6 | Parar processo |

---

## Solução de Problemas

### Disassembler não funciona
```bash
pip install capstone
```

### Análise PE falha
```bash
pip install pefile
```

### Exportação PDF não funciona
```bash
pip install reportlab
```

### Memory scan lento
- Processos grandes demoram mais
- Limite de 500 strings por padrão
- Processos protegidos têm memória limitada

### Janelas não aparecem no monitor
- Verifique se o processo está rodando
- Janelas muito rápidas podem não ser capturadas
- Use intervalo de refresh menor

---

## Suporte

Para mais informações:
- Consulte o arquivo `REVERSE_ENGINEERING_FEATURES.md` na pasta Contexto
- Verifique os logs em `%USERPROFILE%\Documents\Cage\logs\`

---

*Última atualização: 2025-12-16*
