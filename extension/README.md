# Browser extension / Extensão de navegador

## EN

Target: Chrome/Chromium, Manifest V3. Load unpacked from this folder
(`chrome://extensions` → Developer mode → Load unpacked). Not published
to any store.

Privacy contract: permissions are only `contextMenus` and `storage`,
plus host access to the phish-or-not API origin alone. No `tabs`, no
`history`, no content script, no background monitoring, no automatic
navigation. Right-clicking a link only stashes it in session storage and
lights the badge; opening the popup explains what will be sent and
where, and nothing leaves the browser until **Analyze** is pressed.
Cancel sends nothing. A failed check never implies the link is safe.

Tests: `node --test extension/logic.test.mjs` (mocked API).

## PT-BR

Alvo: Chrome/Chromium, Manifest V3. Carregue sem empacotar desta pasta
(`chrome://extensions` → Modo do desenvolvedor → Carregar sem
compactação). Não publicada em loja nenhuma.

Contrato de privacidade: permissões só `contextMenus` e `storage`, mais
acesso de host apenas à origem da API do phish-or-not. Sem `tabs`, sem
`history`, sem content script, sem monitoramento em background, sem
navegação automática. Botão direito num link só guarda na sessão e
acende o badge; abrir o popup explica o que será enviado e pra onde, e
nada sai do navegador até apertar **Analisar**. Cancelar não envia nada.
Verificação que falha nunca significa link seguro.

Testes: `node --test extension/logic.test.mjs` (API mockada).
