# Gerenciador de Senhas Desktop

Aplicacao desktop em Python/Tkinter para manter um cofre compartilhado de senhas do setor. O projeto preserva a compatibilidade com o formato de dados do projeto web original e pode trabalhar com armazenamento local em arquivo ou SQL Server.

## Recursos

- Login por usuario com senha protegida por `scrypt`.
- Cofre compartilhado com cadastro, edicao, exclusao, busca, visualizacao e copia de senhas.
- Gerador de senha forte integrado ao formulario.
- Area administrativa para criar e desativar usuarios.
- Auditoria de login, logout, usuarios e alteracoes no cofre.
- Senhas do cofre criptografadas com `AES-256-GCM`.
- Suporte a `database.json` local ou tabelas SQL Server via `pyodbc`.
- Empacotamento para Windows com PyInstaller.

## Requisitos

- Windows com Python 3.10 ou superior.
- Tkinter disponivel no Python usado para executar o app.
- `pyodbc` e um driver ODBC do SQL Server somente se `DB_PROVIDER=sqlserver`.
- `pyinstaller` somente para gerar o executavel.

O modo padrao (`DB_PROVIDER=file`) usa apenas a biblioteca padrao do Python.

## Inicio Rapido

Copie o arquivo de exemplo de configuracao:

```powershell
copy .env.example .env
```

Edite o `.env` antes do primeiro uso. Em uma instalacao nova, defina `APP_SETUP_TOKEN` com pelo menos 16 caracteres para liberar a criacao do primeiro administrador.

Execute o app:

```powershell
py -3 main.py
```

Se o launcher `py` nao estiver instalado, use:

```powershell
python main.py
```

Ou use o atalho:

```powershell
run_app.bat
```

Se a base ainda nao tiver usuarios, o app abre na tela de primeiro acesso. Depois que o administrador inicial for criado, as proximas aberturas entram direto na tela de login.

## Configuracao

As principais variaveis ficam no `.env`:

| Variavel | Uso |
| --- | --- |
| `APP_TITLE` | Titulo exibido na janela. |
| `DB_PROVIDER` | `file` para arquivo local ou `sqlserver` para banco SQL Server. |
| `APP_MASTER_KEY` | Chave de 32 bytes em hex ou base64. Use o mesmo valor em todos os computadores que compartilham a base. |
| `DATA_DIR` | Pasta usada para `database.json` e `master.key` no modo arquivo. |
| `APP_SETUP_TOKEN` | Codigo exigido para criar o primeiro administrador. |

Por padrao, o app grava dados locais em:

```text
data/database.json
data/master.key
```

Se `APP_MASTER_KEY` ficar vazio, o app gera `data/master.key` automaticamente. Guarde essa chave com cuidado: sem ela, as senhas ja cadastradas nao podem ser descriptografadas.

## SQL Server

Para usar SQL Server, configure `DB_PROVIDER=sqlserver`, preencha as variaveis `SQLSERVER_*` no `.env`, instale `pyodbc` e tenha um driver ODBC do SQL Server no Windows.

```powershell
py -3 -m pip install pyodbc
```

Se necessario, substitua `py -3` por `python` nos comandos.

Com `SQLSERVER_DRIVER=auto`, o app tenta localizar automaticamente drivers como `ODBC Driver 18 for SQL Server`, `ODBC Driver 17 for SQL Server` ou `SQL Server`.

## Testes

```powershell
py -3 -m unittest discover -s tests
```

Alternativa:

```powershell
python -m unittest discover -s tests
```

## Gerar EXE

Instale as dependencias de empacotamento:

```powershell
py -3 -m pip install pyinstaller pyodbc
```

Se necessario, substitua `py -3` por `python` nos comandos.

Gere o executavel:

```powershell
build_exe.bat
```

O arquivo final sai em:

```text
output/Gerenciador de Senhas.exe
```

O executavel usa o `.env` da pasta base do projeto. Ao copiar para outro computador, mantenha a pasta base com `.env` e a subpasta `output` com o `.exe`.

## Estrutura

```text
main.py                                Entrada da aplicacao
src/gerenciador_senhas_desktop/app.py  Interface Tkinter
src/gerenciador_senhas_desktop/core.py Regras de negocio e armazenamento
src/gerenciador_senhas_desktop/aes_gcm.py Implementacao AES-256-GCM
tests/test_core.py                     Testes unitarios
docs/GUIA_DE_USO.md                    Guia detalhado de instalacao e operacao
```

## Documentacao

Leia [docs/GUIA_DE_USO.md](docs/GUIA_DE_USO.md) para detalhes de primeiro acesso, configuracao, SQL Server, empacotamento e cuidados antes de publicar no Git.
