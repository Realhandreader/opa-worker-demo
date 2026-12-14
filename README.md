# OPA Worker Demo

Локальний приклад Policy as Code на TypeScript, Cloudflare Workers і Open Policy Agent. Worker передає JSON у скомпільовану політику WebAssembly та повертає рішення. Для запуску не потрібні ключі AI, обліковий запис Cloudflare чи хмарний деплой.

## Швидкий старт

Node.js 24 LTS і npm. У першому терміналі виконайте

```sh
git clone https://github.com/Realhandreader/opa-worker-demo.git
cd opa-worker-demo
npm ci
npm run dev
```

Коли сервер запуститься, відкрийте другий термінал у каталозі репозиторію.

```sh
npm run demo
```

Enter надсилає запит або переходить до наступної сцени. Для всіх семи запитів без пауз виконайте `npm run demo -- --auto`. [Сценарій і джерела](demo/README.md) · [Запис відповідей](demo/replay.txt)

## Повний показ

Після запуску `npm run dev` використайте другий термінал.

| Команда | Результат |
|---|---|
| `npm run demo:compare` | 11 пар рішень Rego v1 і ABAC v2 |
| `npm run demo:jws` | 7 сцен Ed25519 із трасуванням і тестовим перекладом |
| `npm run demo:output` | 7 автономних перевірок відповіді без мережі |

Для інтерактивного показу — `node demo/live-jws.mjs --mock`. Реєстр, документи, MFA й відповіді моделі синтетичні. Підписи та рішення Wasm обчислюються під час запуску.

[План презентації](demo/presentation-plan.md) · [Інструкція Pop!_OS](demo/pop-os.md) · [Власний Cloudflare](demo/setup.md)

## Перевірка

`npm test` запускає Vitest, `npm run check` перевіряє типи. З OPA CLI 1.x виконайте `npm run test:policy`, `npm run build:policy` та `npm run build:demo`.

POST /v1/decide приймає {"labels":["public","local_only"]} і повертає маршрут local. У /v1/demo-infer за замовчуванням немає доступу до AI. Для автономного показу цей маршрут не потрібний.

## AI Cost Governance

Run `npm run demo:cost -- --auto` offline. [Setup and limits](demo/cost-lab.md).

## Policy Obligations

Run `PORT=8788 bash demo/mock.sh` and then `npm run demo:obligations` in another terminal. Use `npm run demo:obligations -- --full --auto` for the full trace or see the [offline replay](demo/obligations-replay.txt). The same /ai handler enforces both modes.

[abac.rego](policies/abac.rego) exports the v2 boolean and v3 structured decision in one Wasm module. Rebuild with `npm run build:demo`. The [executor contract](src/obligations.ts) rejects unknown or unsupported requirements. An optional signed subject.require_review=true requires independent approval. No reviewer is configured, so this stops before document retrieval. The second fixture omits the requirement. It does not approve the first request. Local summaries are restricted to the loopback runner. The simulated model and storage do not incur Cloudflare usage.

## Risk-Based Routing · routing.v1

The local coordinator (Pop!_OS / Ollama) and the Cloudflare Worker use the same
decision format. The local route is authoritative before egress; a cloud
decision alone does not authorize sending a document. Internal documents,
including their IDs, stay local even when Ollama is down.

```sh
npm run demo:routing -- --auto             # cloud simulated; no inference
npm run demo:routing:live -- --auto        # real Ollama on loopback only
npm run test:routing:contract              # 15 contract fixtures + boundary tests
VERIFY_CLOUD_ARTIFACT=1 npm run test:routing:contract  # compare local and cloud Wasm offline
```

[Hybrid setup and A–D walkthrough](demo/hybrid.md) · [Local trace](demo/risk-based-routing.md) · [Cloudflare Worker](demo/cloud-routing.md)

Set ROUTER_URL to the HTTPS origin of your own deployed Worker. Run `npm run demo:routing:hybrid -- --auto` for signed preview after key enrollment. Add `--execute` for real inference. Only the synthetic public announcement can reach the Worker. The internal summary stays on loopback.
