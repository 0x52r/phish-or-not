# Verdict bots / Bots de veredito

## EN

Opt-in only: the bots answer explicit private requests, never send
unsolicited messages, and never monitor groups. Replies carry score,
reasons and a caution in PT-BR or EN, never repost the submitted link
(redacted host only), and disable link previews. Repeated deliveries
answer at most once; invalid events are ignored; errors never echo the
submitted URL. No credentials or user messages enter fixtures or logs —
dedupe state holds only provider event ids, bounded.

**Telegram (first stage)**: `bots/telegram.py` verifies the webhook
secret token, deduplicates `update_id`, private chats only, and returns
the `sendMessage` payload; the operator supplies the bot token outside
this repo.

**WhatsApp feasibility decision: deferred.** Approving it requires, in
order: a Meta Business account and WhatsApp Business Platform number,
accepting per-conversation pricing, public webhook hosting with
signature verification, and a privacy review of Meta as processor.
Until that decision is recorded as approved, `bots/whatsapp.py` stays
disabled (`ENABLED = False`) and exists only so synthetic events prove
the shared core meets the same bar. No live rollout either way without
the maintainer's explicit go-ahead.

## PT-BR

Só opt-in: os bots respondem pedidos privados explícitos, nunca enviam
mensagem não solicitada e nunca monitoram grupos. As respostas trazem
score, motivos e cautela em PT-BR ou EN, nunca repostam o link enviado
(só host redigido) e desativam preview. Entrega repetida responde no
máximo uma vez; evento inválido é ignorado; erro nunca ecoa a URL
enviada. Nenhuma credencial ou mensagem de usuário entra em fixture ou
log — o estado de dedupe guarda só ids de evento, com limite.

**Telegram (primeiro estágio)**: `bots/telegram.py` verifica o secret
token do webhook, deduplica `update_id`, só chat privado, e retorna o
payload `sendMessage`; o operador fornece o token do bot fora deste
repo.

**Decisão de viabilidade do WhatsApp: adiada.** Aprovar exige, nesta
ordem: conta Meta Business e número da WhatsApp Business Platform,
aceitar o custo por conversa, hospedagem pública de webhook com
verificação de assinatura e revisão de privacidade da Meta como
processadora. Até essa decisão ser registrada como aprovada,
`bots/whatsapp.py` fica desligado (`ENABLED = False`) e existe só para
eventos sintéticos provarem que o núcleo compartilhado atinge o mesmo
nível. Nenhum rollout ao vivo sem o sim explícito do mantenedor.
