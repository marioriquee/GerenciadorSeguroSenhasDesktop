# Guia de Uso e Instalacao

Este guia complementa o `README.md` com os passos de configuracao, operacao e publicacao do Gerenciador de Senhas Desktop.

## 1. Preparar o Ambiente

Confira se o Python esta instalado:

```powershell
py -3 --version
```

Se o launcher `py` nao estiver disponivel, use `python` nos comandos:

```powershell
python --version
```

Clone ou copie o projeto para a maquina, entre na pasta do projeto e crie o arquivo de configuracao:

```powershell
copy .env.example .env
```

O modo local em arquivo nao precisa de dependencias externas. Para SQL Server, instale tambem:

```powershell
py -3 -m pip install pyodbc
```

Para gerar `.exe`, instale:

```powershell
py -3 -m pip install pyinstaller pyodbc
```

## 2. Configurar o `.env`

Variaveis principais:

| Variavel | Obrigatoria | Descricao |
| --- | --- | --- |
| `APP_TITLE` | Nao | Nome exibido na janela do app. |
| `DB_PROVIDER` | Sim | Use `file` ou `sqlserver`. |
| `APP_MASTER_KEY` | Recomendado | Chave de 32 bytes em hex ou base64. |
| `DATA_DIR` | No modo `file` | Pasta de dados local. Padrao: `./data`. |
| `APP_SETUP_TOKEN` | Primeira instalacao | Codigo com pelo menos 16 caracteres para criar o primeiro administrador. |

Use uma `APP_MASTER_KEY` fixa quando mais de um computador precisar acessar a mesma base. Se cada computador gerar sua propria `master.key`, ele so conseguira abrir as senhas criadas com aquela chave.

## 3. Primeiro Acesso

Em uma base nova, configure `APP_SETUP_TOKEN` no `.env` antes de abrir o app. Ao iniciar, a aplicacao detecta que nao existem usuarios e mostra a tela de primeiro acesso.

Depois de criar o administrador inicial:

- o usuario passa a entrar pela tela de login;
- novos usuarios podem ser criados pela area `Usuarios`;
- somente administradores veem as telas `Usuarios` e `Auditoria`.

## 4. Rodar o App

Execute diretamente:

```powershell
py -3 main.py
```

Alternativa:

```powershell
python main.py
```

Ou use:

```powershell
run_app.bat
```

O app abre uma janela desktop com as areas principais:

- `Senhas`: busca, cadastro, edicao, exclusao, visualizacao e copia de senhas.
- `Usuarios`: criacao e desativacao de usuarios, disponivel para administradores.
- `Auditoria`: historico recente de autenticacao e alteracoes, disponivel para administradores.

## 5. Armazenamento Local

Com `DB_PROVIDER=file`, os dados ficam em:

```text
data/database.json
data/master.key
```

O `database.json` guarda usuarios, registros do cofre e auditoria. As senhas do cofre sao gravadas criptografadas com `AES-256-GCM`; a senha de login dos usuarios e validada por hash `scrypt`.

Nao envie `data/`, `.env` ou chaves reais para o Git. Esses itens ja estao protegidos pelo `.gitignore`, mas vale conferir antes de publicar.

## 6. SQL Server

Com `DB_PROVIDER=sqlserver`, preencha no `.env`:

```text
SQLSERVER_DRIVER=auto
SQLSERVER_HOST=000.000.000.000
SQLSERVER_PORT=1433
SQLSERVER_DATABASE=Senhas
SQLSERVER_USER=usuario_sql
SQLSERVER_PASSWORD=senha_sql
SQLSERVER_ENCRYPT=false
SQLSERVER_TRUST_SERVER_CERTIFICATE=true
```

Se usar instancia nomeada, preencha `SQLSERVER_INSTANCE` e deixe a porta sem uso operacional.

As tabelas configuradas em `SQLSERVER_TABLE_USUARIOS`, `SQLSERVER_TABLE_SENHAS` e `SQLSERVER_TABLE_AUDITORIA` precisam ter as colunas esperadas pelo app:

- Usuarios: `Id`, `Nome`, `Usuario`, `Perfil`, `Ativo`, `AlgoritmoHashSenha`, `SaltSenha`, `HashSenha`, `ParametrosHashSenha`, `CriadoEm`, `AtualizadoEm`, `UltimoLoginEm`.
- Senhas: `Id`, `Titulo`, `Login`, `Url`, `Categoria`, `Observacoes`, `AlgoritmoCriptografia`, `SenhaCriptografada`, `VetorInicial`, `TagAutenticacao`, `CriadoPorUsuarioId`, `AtualizadoPorUsuarioId`, `CriadoEm`, `AtualizadoEm`.
- Auditoria: `Id`, `UsuarioId`, `Usuario`, `Acao`, `RegistroAlvoId`, `Resumo`, `CriadoEm`.

O modo SQL Server carrega a base e salva as tabelas novamente em cada alteracao. Use tabelas dedicadas para o app e mantenha backup antes de apontar para uma base existente.

## 7. Testes

Rode os testes unitarios:

```powershell
py -3 -m unittest discover -s tests
```

Alternativa:

```powershell
python -m unittest discover -s tests
```

Os testes cobrem:

- vetores AES-256-GCM compativeis com Node;
- criacao de administrador, login, cofre, usuarios e auditoria;
- rejeicao de senha fraca e usuario curto;
- leitura segura de registros com criptografia invalida;
- selecao automatica de driver SQL Server.

## 8. Gerar Executavel

Gere o `.exe` com:

```powershell
build_exe.bat
```

Saida esperada:

```text
output/Gerenciador de Senhas.exe
```

O executavel procura o `.env` na pasta base do projeto. A estrutura recomendada para copiar para outro computador e:

```text
GerenciadorSenhas/
  .env
  output/
    Gerenciador de Senhas.exe
```

Use a mesma `APP_MASTER_KEY` em todas as maquinas que compartilharem os mesmos dados.

## 9. Checklist Antes de Publicar no Git

Antes do primeiro commit, confira:

- `.env` nao aparece em `git status`;
- `data/`, `build/`, `output/` e arquivos `.exe` nao aparecem em `git status`;
- `.env.example` esta sem senhas reais;
- `README.md` e este guia estao atualizados;
- os testes passam localmente.

Comandos uteis:

```powershell
git status --short
py -3 -m unittest discover -s tests
```

Se necessario, substitua `py -3` por `python`.

Se o repositorio remoto ainda nao estiver configurado:

```powershell
git remote add origin <url-do-repositorio>
git push -u origin master
```

## 10. Solucao de Problemas

Erro `IM002` no SQL Server:
verifique se existe um driver ODBC instalado no Windows e mantenha `SQLSERVER_DRIVER=auto` para o app tentar os drivers disponiveis.

Erro de chave mestra:
confira se `APP_MASTER_KEY` tem exatamente 32 bytes em hex ou base64. Se estiver usando `data/master.key`, garanta que o arquivo foi preservado.

Registros nao descriptografados:
isso normalmente indica que a senha foi criada com outra chave mestra ou que o payload criptografado foi alterado. O app pula registros invalidos e exibe um aviso.
