=== MightyShield ===
Contributors: tylerjohnsondesign
Donate link: https://builtmighty.com
Tags: woocommerce, security, firewall, fraud, card-testing
Requires at least: 6.6
Tested up to: 7.1
Stable tag: 3.2.0
Requires PHP: 8.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Stops card testing and stolen-card orders. Scores every order, shows what enforcing would cost you, and can verify a card instead of refusing it.

== Description ==

MightyShield protects WooCommerce stores from card testing attacks and stolen-card orders. Every order is scored out of 100 by 57 checks, optionally reviewed by an AI model, and then acted on once — held, challenged, refused, or let through — according to rules you set.

Nothing is enforced until you say so. MightyShield installs in Observe mode: it rates every order and records what it would have done, so you can tune it against your own traffic before it touches a single sale.

**Features:**

* Block non-whitelisted IPs from Store API cart and checkout endpoints
* Auto-detect and whitelist server IP on activation
* Allowlist by IP/CIDR, WordPress user, role, email, phone, name, postcode, city or country, with one-click allowlisting from the logs. An allowlisted order is still rated and still recorded — the allowlist stops MightyShield acting on the rating, so your tuning report and review queue keep telling you the truth
* Trust rating out of 100 — every check contributes a cost you control, so several small concerns add up instead of one check deciding alone
* Six risk levels. Four have a threshold and an action you choose — no action, flag, 3-D Secure, or one of three kinds of hold — and the two at the bottom always refuse
* 3-D Secure as a graded response — ask the bank to verify the cardholder instead of refusing. A real customer taps a prompt and the sale completes; somebody using a stolen card cannot, and liability for a dispute moves to the card issuer
* Per-IP checkout rate limiting (configurable, default 20/hour)
* Velocity detection — flags IPs using multiple emails or rapid-fire orders
* Temporary IP blocking after repeated failed payments
* Disposable email domain blocking (160+ built-in domains plus custom list)
* Suspicious order amount detection
* Score-based fake address detection
* Billing and delivery address comparison — the classic stolen-card shape, weighted so gifts and work deliveries are not punished for it
* Country lists — bar where you do not sell, and mark where you want a closer look
* Phone checks — a US area code from the wrong state, and virtual-line numbers nobody can be reached on
* "Large order" judged against your own takings rather than a figure picked out of the air, plus an optional hard ceiling
* Allow and block lists that match on phone, name, postcode, city, country and email as well as IP address
* An alert when an order rates where your settings would hold it, sent even in Observe mode, at most one an hour
* A background pass that rates your existing orders, so a fresh install starts out recognising your regulars
* A forecast of what enforcing would do to orders you have already taken, including how many real customers it would have turned away
* Smarty USPS address verification for US billing addresses with automatic ZIP/State fallback
* ZIP/State mismatch detection — catches US orders where the ZIP prefix doesn't match the state
* Honeypot hidden field — invisible bot trap
* Checkout timing — signed token detects implausibly fast (automated) submissions, unaffected by IP or product changes
* Device fingerprinting — detects automated browsers and timezone/country mismatches
* Card checks — reads back what your processor says about the card (address match, security code, prepaid, its own risk rating) and scores it
* Customer history — email, phone, delivery address, network and card are remembered across orders as salted hashes, so a fraudster who changes one detail is still recognised
* Outcome learning — completions, refunds, chargebacks, your own fraud verdicts and refused checkouts all feed back into the next order's rating
* AI review — send only the risk levels you choose to Anthropic, OpenAI or Google for a second opinion, before the order is decided
* Setup walkthrough — a guided first run covering the decisions that matter
* Device velocity limiting — rate-limits by device signature regardless of IP, catching VPN/IP-rotating attackers
* Bot challenge — Cloudflare Turnstile or Google reCAPTCHA v3 at checkout
* Persistent IP blocklist with CIDR support, plus one-click blocking from the logs
* Settings link on the plugins page for quick access
* Admin dashboard with stats, top blocked IPs, and filterable logs
* Daily auto-cleanup of old logs and expired rate limits
* CSV log export

== Frequently Asked Questions ==

= Will this block real customers? =

It ships in Observe mode, so on day one it blocks nobody at all: it rates orders and records what it would have done, and you turn enforcement on when the ratings look right for your traffic.

Once enforced, no single ordinary check turns anyone away by itself. Checks contribute a cost to a rating out of 100, and the rating picks the level. Only the things a real customer essentially cannot do — filling in a hidden field that is invisible on the page, a browser announcing that software is driving it, a card the bank has already charged back — decide an order on their own.

The Scoring tab shows how often each check fires on your own orders. Anything firing on most of them is describing your customers rather than your fraudsters, and should be turned down.

= Will this cost me sales? =

It is built so that it does not have to. Refusing an order is the last thing on a ladder, not the first, and there are two steps before it that cost you nothing.

The first is 3-D Secure. Instead of turning a suspicious order away, MightyShield can ask the customer's bank to verify them — the prompt people are used to seeing from their banking app. A real cardholder passes it and the sale goes through as normal. Somebody using a stolen card cannot, and for the ones that do complete, liability for a chargeback moves to the card issuer. That is the point: the orders you are least sure about become the ones you are least exposed on. It needs a processor that supports it, and the Payment tab tells you whether yours does.

The second is holding. An order can be authorised without being captured, or taken and held before fulfilment, so you look at it before anything ships rather than deciding at checkout on a number.

And before any of that, Observe mode and the forecast on the Shielding tab tell you, in your own orders, how many real customers a given threshold would have turned away. You do not have to guess.

= I allowlisted a customer's email address, but their order was still held. Why? =

Because at checkout, an email address is something the shopper typed, not something they proved. If typing an allowlisted address were enough, anyone who learned one could opt out of every check. So an email entry exempts a customer only when they are signed in to the account that owns it. The same goes for the phone, name, postcode, city and country entries: they apply when you review a stored order, never at checkout. To exempt a guest, allowlist their IP address; to exempt a regular, allowlist their account or their role.

= What IPs should I whitelist? =

The server IP is auto-whitelisted on activation. You may also want to whitelist your CDN IPs, payment gateway callback IPs, or office IPs if they access the Store API directly.

= Every event in my log shows 127.0.0.1 or my server's own address. Why? =

Your site is behind a reverse proxy or a load balancer on the same machine, so every visitor reaches PHP from that address. Because the server's own address is allowlisted, nothing is being enforced. MightyShield does not trust X-Forwarded-For on its own, since a shopper can send that header themselves. Tell it which header your proxy sets by adding `define( 'MSHIELD_IP_HEADER', 'HTTP_X_REAL_IP' );` to wp-config.php; the header is read only from connections that arrive from a private or loopback address, or from a Cloudflare edge. Cloudflare's own CF-Connecting-IP header is recognised without any setting.

= Does this work with block-based checkout? =

Yes, and identically. Every check runs on both checkouts, including the ones that need something from the browser — the checkout timer, the device check, the hidden trap field and the bot challenge — so the same order is judged the same way whichever checkout your store uses.

MightyShield detects which checkout you use. The Store API Firewall's Allowlist mode, which closes the cart and checkout endpoints to everyone not on your allowlist, steps aside on a store whose checkout is the block one, because that checkout is built on those endpoints; the rating protects them instead, and the mode still governs every other Store API route. There is no setting that closes your checkout.

= In what order does everything happen? =

1. The order is scored by every check that applies.
2. If you have AI review on, and the rating landed on a level you selected, a model gives its own rating.
3. The final rating picks a risk level, and that level's action is carried out — which may mean refusing the checkout before any order exists and before your processor is contacted.
4. The order is created.
5. How it turns out is remembered against the customer, address, network and card, and counts towards their next order.

Card checks are the one exception, and only because they have to be: your processor does not report whether the address and security code matched until after the payment. Those answers are scored the same way and added to what the checkout found, but by then the only thing left to do is hold the order before it ships.

= How do I know it's working? =

Check **WooCommerce > MightyShield > Dashboard** for blocked request counts and top blocked IPs. The **Logs** tab shows every blocked, rate-limited, and flagged event.

= What is Smarty address verification? =

Smarty verifies US billing addresses against USPS data to catch fake, non-existent, and undeliverable addresses. It requires a free API key from smarty.com. If the API is unavailable or out of tokens, MightyShield automatically falls back to ZIP/State mismatch detection.

= Which Stripe plugin version do I need? =

Rating, holding and refusing orders work with any payment method. Reading Stripe's own results back — disputes, the billing-address and security-code checks on a card, and declined payments — uses a hook that WooCommerce Stripe Gateway added in 9.8.0. On an older Stripe plugin those three quietly do nothing, and MightyShield says so on its own screens until you update.

= What does the honeypot do? =

The honeypot adds an invisible field to the checkout form. Real customers never see or fill it, but automated bots do. It is one of very few checks set to decide an order on its own, because a person using your site cannot trip it: the field is off-screen, hidden from screen readers and out of tab order. A filled trap field refuses the checkout and temporarily bars the address.

= Can I use MightyShield in my own language? =

Yes. Everything it shows a merchant or a shopper is translatable, the admin screens' scripts included. Once the plugin is on WordPress.org, translations come from translate.wordpress.org as language packs and install themselves; that is also where to contribute one. A translation of your own goes in wp-content/languages/plugins/ as mighty-shield-LOCALE.mo, or in the plugin's own languages folder, and is picked up on the next page load.

== Installation ==

1. Install and activate MightyShield. WooCommerce must already be active.
2. The setup wizard opens on activation. It takes about two minutes and covers scoring strictness, the bot challenge, alerts, and whether to enforce.
3. Leave it in **Observe** mode to begin with. MightyShield rates every order and records what it would have done, without turning anyone away.
4. After a week of your own traffic, open **WooCommerce > MightyShield > Scoring**. Any check firing on most of your orders is describing your customers rather than your fraudsters — turn it down.
5. When the ratings look right, set the protection control on the Dashboard to **Active**.

Optional, and worth doing:

* **Network checks.** Set a free MaxMind licence key under **WooCommerce > Settings > Integrations > MaxMind Geolocation**. MightyShield reads that database to tell a home connection from a data centre and to compare where an order was placed with where it ships. Without a key those two checks stay quiet.
* **Bot challenge.** Add a Cloudflare Turnstile or Google reCAPTCHA key on the Shielding tab.
* **Address verification.** Add a free Smarty key on the Scoring tab to check US addresses against USPS records.
* **AI review.** Add an Anthropic, OpenAI or Google key on the AI Review tab, and choose which risk levels are worth spending a call on.

== External services ==

MightyShield works without any of these. Each one is listed with what it sends, when, and who runs it. Everything below fails open: if a service is unavailable, MightyShield loses that evidence and the sale goes through.

**MaxMind GeoLite2** (download.maxmind.com) — used to tell a hosting provider from a home connection, and to compare the country an order was placed from with the country it ships to. MightyShield downloads the GeoLite2 ASN database once a week using the licence key you set in WooCommerce's own MaxMind Geolocation integration, and reads it on your own server. Your licence key is sent to MaxMind to authorise the download. **No customer data, and no IP address, is ever sent to MaxMind.** Nothing happens at all unless you have set a licence key.
Terms: https://www.maxmind.com/en/site-terms-and-conditions | Privacy: https://www.maxmind.com/en/privacy-policy | EULA: https://www.maxmind.com/en/geolite2/eula

**Smarty (US Street Address API)** (us-street.api.smarty.com) — verifies that a US billing address exists and is deliverable. Off by default. When you enable it and add a key, the customer's street, city, state and postcode are sent to Smarty at checkout, along with your credentials.
Terms: https://www.smarty.com/legal/terms-of-service | Privacy: https://www.smarty.com/legal/privacy-policy

**Cloudflare Turnstile** (challenges.cloudflare.com) — bot challenge. Off by default. When enabled, the challenge widget is loaded from Cloudflare in the customer's browser, and MightyShield sends Cloudflare the challenge token, your secret key and the customer's IP address to verify it.
Terms: https://www.cloudflare.com/website-terms/ | Privacy: https://www.cloudflare.com/privacypolicy/

**Google reCAPTCHA v3** (www.google.com/recaptcha) — the alternative bot challenge. Off by default. Same shape as Turnstile: the widget loads from Google, and the token, your secret key and the customer's IP address are sent to Google to verify.
Terms: https://policies.google.com/terms | Privacy: https://policies.google.com/privacy

**disposable-email-domains (GitHub)** (raw.githubusercontent.com) — a public, community-maintained list of throwaway email providers. **On by default.** Once a day MightyShield downloads the list from raw.githubusercontent.com. This is a download only — nothing about your store or your customers is sent. Turn it off on the Scoring tab and MightyShield falls back to its built-in list.
Terms: https://docs.github.com/site-policy/github-terms/github-terms-of-service | Privacy: https://docs.github.com/site-policy/privacy-policies/github-privacy-statement

**AI review — Anthropic (api.anthropic.com), OpenAI (api.openai.com) or Google (generativelanguage.googleapis.com)** — a second opinion on orders at the risk levels you choose. Off by default, and it does nothing until you add a key for one provider. When it runs, MightyShield sends that provider the order: billing and shipping address, email, phone, IP address, order value, line items, payment method, which checks fired, and a count of previous orders for that customer. "Redact personal details" on the AI Review tab masks names, streets, email addresses, phone numbers and IP addresses before they are sent, and it is **on by default**.
Anthropic — Terms: https://www.anthropic.com/legal/commercial-terms | Privacy: https://www.anthropic.com/legal/privacy
OpenAI — Terms: https://openai.com/policies/terms-of-use | Privacy: https://openai.com/policies/privacy-policy
Google — Terms: https://ai.google.dev/gemini-api/terms | Privacy: https://policies.google.com/privacy

== Privacy ==

MightyShield stores the following on your own server, and sends none of it anywhere except as described above.

* **Identities are stored hashed, never in the clear.** Email addresses, phone numbers, delivery addresses, device signatures, network blocks and card fingerprints are salted and hashed with a key unique to your site, so MightyShield can recognise a returning customer without holding their details. The salt is deleted when the plugin is uninstalled, which makes the hashes permanently unreadable.
* **Logs** hold IP addresses, user agents and billing email addresses for blocked and flagged events. Kept 30 days by default; configurable on the Logs tab.
* **IP lookups** cache the country and network of each checkout's IP address, keyed by the address, so the network checks do not repeat a lookup. Kept 90 days after the address was last seen.
* **Order ratings** hold the score, the level, which checks fired, and the address the order was placed from. Kept as long as the order exists. When you remove personal data from an order in WooCommerce, MightyShield anonymises its copy of the address and the AI's reasons and the order's log entries along with it.
* **Uninstalling removes all of it** — every table, every setting, and the hashing salt. Order notes and the fraud metadata attached to an order are deliberately left alone, because they are part of your own record of what happened.

MightyShield answers WordPress's personal data export and erase requests from **Tools > Export Personal Data** and **Tools > Erase Personal Data**. The export includes what MightyShield holds about the person: their log entries and a summary of their hashed identities. The erase request removes their log entries and reports the hashed identities as retained, with the reason: they contain no readable data, and they are what stops somebody refused for fraud from coming straight back under a new name.

== Screenshots ==

1. The Dashboard — protection state, recent ratings, and what MightyShield has been doing.
2. The Scoring tab — every check, what it costs, and how often it has fired on your own orders.
3. Shielding — the six risk levels, their thresholds, and what each one does.
4. AI Review — provider, model, spend cap, and which levels are worth a call.
5. An order's rating, on the order screen.
6. The review queue.

== Upgrade Notice ==

= 3.0.0 =
* Changed: the Risk Levels table on the Shielding tab is colour coded from Trusted to Banned, and changing what a level does now rewrites the description, what happens to the money, and whether the order reaches your processor, instead of leaving the old action's words on screen.
Fixes three network checks that had never worked and removes a blocking request from every checkout. Adds billing-vs-delivery, country and phone checks, richer allow and block lists, low-rating alerts, and a pass that rates your existing orders so a new install starts out knowing your customers. If you want the network checks back, set a free MaxMind licence key under WooCommerce > Settings > Integrations.

== Changelog ==

= 3.2.0 =
* New: orders MightyShield holds have their own status, Needs Review, instead of On hold. They go straight to it, without passing through Processing or On hold, so the emails, app alerts and card charges those set off never start. You can also set it by hand on any order to stop it. Customers see On hold in their account.
* New: approving an order sends it where it was heading, and WooCommerce's own emails go out then, once each. A bank transfer goes to On hold to wait for the money.
* New: a customer whose order is held at checkout gets a plain receipt that does not mention the review, in place of WooCommerce's "on hold" email. Turn it off under WooCommerce > Settings > Emails.
* New: rate past orders from WP-CLI, with `wp mighty-shield backfill start`, `status` and `stop`.
* Changed: an order you approve or mark Clean now shows as Trusted, so it no longer looks like a bad order still waiting on you. The rating the checks gave it is shown on the order and when you point at the rating in the orders list, and the reports still use it.
* Changed: undecided orders that earlier versions left On hold move to Needs Review once, in the background, with a note and no emails.
* Changed: deactivating MightyShield puts held orders back On hold, because WooCommerce hides orders whose status it does not recognise. Deactivate it before going back to an older version.
* Fixed: changing a held order's status in wp-admin could charge a reserved card before the order was held again. Only approving, blocking, cancelling or refunding takes an order out of Needs Review now.
* Fixed: with the block checkout and Stripe, a customer whose order was held before payment saw an error although the order had been placed.
* Fixed: WooCommerce's "New order" email went out for orders MightyShield was holding, so stores that pack and ship from that email could ship an order suspected of fraud. It is now held back until somebody approves the order, and sent then. An order approved before payment sends it once the customer pays.
* New: staff are emailed to review each held order, with the reason, the rating, what happened to the money, and buttons to approve or deny. It goes to whoever gets the New order email unless you choose otherwise, under WooCommerce > Settings > Emails. An order held after its New order email went out sends a "Stop, do not ship" version. After 25 in an hour you get one pointing at the queue instead.
* New: a page for reviewing one order that fits a phone. The buttons in the email open it. You sign in and confirm there, so opening or forwarding the email never approves anything.
* New: orders with a card check or a background AI review still running wait for it before the New order email is sent, for about ten minutes at most.
* Changed: a held order can no longer be moved to Processing or Completed from the WooCommerce app, shipping software or anything else that uses the WooCommerce API. The change is refused with a link to the review page. Before, the card could be charged and the customer told their order was on its way before MightyShield put the order back on hold. The link is also in the order's private notes, which the app shows.
* Changed: an order that gets a review email no longer also sends the low-rating alert.
* Fixed: a background AI review that held an unpaid order ended its own background job partway through, which left the order in the review queue and stopped other jobs waiting behind it.
* Fixed: a background AI review could hold an order while the customer was still answering their bank's 3-D Secure prompt. The payment went through, but the order said nothing had been charged and that there was nothing to refund.
* Fixed: Approve or Block on an order somebody else had already decided is now refused. Approving an order that had just been blocked could take it out of Cancelled.
* Fixed: clicking Approve twice, or two people deciding at the same moment, could run the decision twice and email the customer twice. One decision is made at a time now.
* Fixed: Block on a card reserved through the official Stripe plugin released the money but left the order waiting in the queue. Stripe is asked whether the money was released, and the order is cancelled when it was.
* Fixed: on stores using WooCommerce's older order storage, orders that were flagged but not held never appeared in Fraud Review.
* Fixed: with WooCommerce Subscriptions, holding an order marked every renewal of its subscription to be held as well, even after the order was approved.
* Fixed: on the block checkout, an order with nothing to pay was not held when its rating said to hold it before payment.
* Fixed: an order approved before payment is held again when the card it is then paid with fails its checks. It used to go through.
* Fixed: with Payment Plugins for Stripe, a reserved payment captured in the Stripe dashboard still read as reserved, so approving it tried to take the money again.
* Fixed: an order whose payment MightyShield cannot confirm says to check with your payment processor. It used to say there was nothing to refund.
* Fixed: with WooCommerce Subscriptions and the classic checkout, an order held before payment never got its subscription, so a customer who was approved and paid once was never billed again.
* Fixed: an order marked Fraud while the customer was still paying went through when the payment arrived. It is held now.
* Fixed: when a card was declined and the customer tried another on an order set to be reserved only, the second card was charged in full. That includes Payment Plugins for Stripe, which has a pay route of its own. If the customer switches to a payment method that cannot reserve, the order is held before payment instead.
* Fixed: a payment left unfinished, such as a bank prompt open in another tab, could still be completed after the order was held. It is cancelled now with the official Stripe plugin, Payment Plugins for Stripe and WooPayments. That covers every payment the order was started with, not only the last. If one cannot be cancelled, the order tells you to check with your payment processor first, and so does the message with the payment link after you approve it.
* Fixed: after you approved an order held before payment, the payment link could pick up a reservation from an earlier try instead of charging. If nobody captured it, the store was never paid. That reservation is released now when the customer pays from the link, so the link always takes the payment.
* Fixed: money a customer had already agreed to reserve could be released when they tried again, or when a card check or a background AI review ran late. It is left alone now while the order waits for your decision. If the customer changed payment method in between, the order tells you to check with your payment processor, because Block cannot release that one for you.
* Fixed: a second try that rated better could turn an order set to be reserved only into a full charge.
* Fixed: an order set to be reserved only was charged in full when it was paid through Stripe's Adaptive Pricing. It is held before payment now.
* Fixed: a store with payment capture code of its own could override MightyShield, so an order it was to reserve was charged.
* Fixed: an order you had already approved, and that rated badly on another try, got a note saying it was held. The note now says your approval stands.
* Fixed: a blocked IP address could reach the block checkout by writing its web address in different capitals.
* Fixed: with Payment Plugins for Stripe, a customer trying to pay for a held order was told its status was Needs Review.
* Fixed: with Payment Plugins for Stripe, an order set to be held before payment could be charged and sent on its way, because that plugin runs the checkout in a way MightyShield did not recognise.
* Fixed: a background AI review that ran late could put an order somebody had already approved back on hold.
* Fixed: with Payment Plugins for Stripe, blocking an order whose reserved payment had already been captured said there was nothing to refund, when the gateway had refunded it.
* Fixed: the Approve button on the order screen, and other blue buttons in MightyShield, turned white with white text when you pointed at them.

= 3.1.0 =
* Fixed: a real customer who was refused a few times could never check out again. Every refusal counted against their email, phone and address forever, so after three they were marked as having a poor history, which got them refused again. Refusals now fade, losing half their weight every seven days, and retries within the same hour count once. A customer who was only ever refused is back to normal within a few weeks without anybody doing anything. Existing customers are converted on upgrade.
* Fixed: Mark as Clean did not let the customer back in. It now clears their refused checkouts, the payment declines counted against their mailbox, any temporary block, and the blocklist entry made if the order was blocked in review. It also trusts them for 90 days. Marking an order as fraud ends that trust.
* New: trusted-customer pass. For as long as you choose, a checkout from a trusted customer that would have been refused is held for review instead, before any payment is taken. It never approves an order by itself, so it also works for guests: anyone who types a trusted email gets a held order and nothing more. A customer signed in to their own account also gets the returning-customer credit. A banned network or device is still refused.
* New: Customers tab. Look a customer up by email or phone and see, in plain words, what is stopping them at checkout and roughly when it will clear. From there you can clear their refused checkouts, trust them for 7 to 365 days, or stop trusting them. Every action goes in the log.
* New: the order panel shows how many refused checkouts the customer has and whether they are trusted, with a button to clear the refusals and a link to their page on the Customers tab.
* Changed: the AI review is told how many refusals still count and that they were the plugin's own decisions, not a reviewer's verdict. It is also told when a reviewer has marked the customer as trusted. Before, a long run of refusals was presented as evidence and pushed the score lower still.
* Changed: the personal data export includes the current penalty for refused checkouts and any trusted-customer pass.
* Changed: a refused customer is now asked to contact the store instead of being told to try another card or check their details and try again. Following that advice got real customers refused over and over. The Blocking tab now warns you if you have not added a line saying how to reach you.
* Fixed: the phone area-code check flagged every APO/FPO customer, because it compared their phone with the military "state" on the delivery address, and it read foreign numbers written without a country code as American. A Monterrey number became a California one. It now checks only numbers that can only be North American, compares them with both the billing and the delivery state, and ignores military addresses. The virtual-line check uses the same rule.
* Fixed: trying again straight after a refusal made a customer look more like a bot. Neither checkout issues a new timing token or captcha token after an error, so the retry scored "timing token missing" and "challenge unanswered". The token from a refused attempt can now be used once more, and a shopper who passed the captcha on that attempt is not marked down if the widget has not finished reloading. Neither applies to a banned customer.
* Fixed: the reason in the activity log was cut off at 255 characters, so a refused checkout often showed only part of what refused it. The full reason is now kept, and the log shows the first three lines with the rest in the event details. Existing logs are converted on upgrade, but reasons already cut off cannot be restored.
* Fixed: shoppers using iCloud Private Relay or Cloudflare WARP were held or refused for history that belonged to strangers. These relays send thousands of people through the same addresses, so every bot refused on one counted against the next real customer to come through it. Relay addresses are no longer treated as anyone's network, so nothing is recorded against them and their past refusals no longer count. Blocking an order in review also no longer adds a relay address to the blocklist, where it would have locked out everyone using it.
* Fixed: a declined card on an order a reviewer had already approved counted against the customer, so their next checkout was refused for "recent declines" on the order staff had just let through. These declines are still logged, but they no longer count.
* Fixed: military addresses (APO/FPO/DPO) are no longer marked "address could not be verified". Smarty has no street records for them in the form service members actually write them, so a deployed customer's order was charged 30 points for an address the Postal Service delivers to. The ZIP and state are still checked against each other, and Pacific military ZIPs (962–966) are now in that table.
* Fixed: correcting your saved address after a declined payment no longer counts as a suspicious account change. A customer whose card failed the bank's address check and then fixed their address was marked down on the very next attempt. A new email address or password still counts.
* Fixed: on Authorize.Net, Square and Braintree, address-check codes that mean "not checked" (B, C and P) were read as failures, so foreign cards were charged for a check that never ran. They are now treated as unknown. Status words in Square's style, such as AVS_ACCEPTED, are now recognised instead of being read by their first letter.
* Fixed: when WooCommerce reused a pending order for another attempt, the earlier attempt's rating was overwritten. Each earlier attempt is now kept on the order, added as an order note, and listed under "earlier attempts" in the MightyShield panel.
* Changed: rating past orders now goes back three years by default instead of one. A returning customer whose orders are older than that, or older than an earlier run reached, is now recognised at checkout: their completed and refunded orders are found by email and linked before they are scored.

= 3.0.1 =
* Fixed: the list of AI models was a year out of date, and every model it offered — including all three defaults — had been made legacy, restricted or switched off by its provider. A store that took the Anthropic default would have stopped being reviewed on 15 October; the Gemini default could no longer be selected on a new account at all. All three lists are current, and the recommended choice for each provider is now one a new account can actually reach.
* Fixed: upgrading moves you off a model your provider has withdrawn, and says so in the log. A model you chose yourself that still works is left exactly as you set it.
* Fixed: reviews could fail with "unexpected response shape" on a current model. Today's models think before they answer and were spending the whole reply budget on it. The budget is four times larger, and on Gemini the reasoning is now explicitly held down — by reading the model's version rather than matching a list of names, which is what went stale last time.
* New: a failed review is retried once against the same provider before anything else is tried. Timeouts and "please try again later" are the most common way a review is lost, and on a store with one provider configured this is the only recovery there is. It never extends the checkout past the time limit already set.
* Changed: when a provider has an outage, the notice no longer says "nothing to change here". If you have no second provider configured, that is the one thing you can change, and it now says so.
* New: if the model you have selected has been retired by its provider, MightyShield says so in those words and points you at the setting. Your provider's own reply says "update your code", which is addressed to a developer rather than to whoever has to change a dropdown.

= 3.0.0 =
* Fixed: an AI provider outage could end a checkout before payment was taken. Nothing in the outage alert can stop a sale any more, and the once-a-day limit on that alert is applied after the email is attempted rather than before — so a mail problem costs you one alert rather than every alert.
* New: choose a second AI provider to try when the first one is down. Only used when that provider is the thing that failed, never when the request itself was wrong, and inside the same time limit — so a fallback can never make a checkout slower than it already was.
* New: choose whether AI review runs during checkout or just after it. Reviewing during checkout is the only way to hold a card before it is charged; reviewing just after keeps a slow provider out of the shopper's way, and a held order is put on hold moments later instead.
* Fixed: on Gemini, a thinking model could spend its whole answer on reasoning and return nothing, reported as an unexpected response. MightyShield now turns thinking off where the model allows it, and when an answer is cut short it says so.
* New: allowlist entries can be narrowed. A warehouse account that needs to skip the bot challenge no longer has to be exempt from holds and refusals as well. Existing entries are unchanged and still exempt everything.
* New: allowlisting a role your customers hold now asks you to confirm it, and says so afterwards. It exempts every shopper on the store, and it used to be one click with no more warning than any other entry.
* Fixed: the allowlist offered nine kinds of entry and would only accept four. Phone, name, postcode, city and country all returned "Invalid allowlist entry type".
* New: a lighter card-testing check. A run of two or three declines and then a charge that works is what card testing actually looks like, and the existing check only fires at ten an hour because it also blocks the address. This one only scores, so it can be far more sensitive without locking out a shopper fumbling a card number.
* Fixed: on Stripe with webhooks configured, each declined charge now counts towards the decline checks. Fifty cards tried through one order counted as one failed payment, because WooCommerce sees one failed order however many cards went through it. Stores without Stripe webhooks keep counting the way they always did, so nothing goes quiet.
* New: the Test connection button is limited to twenty tries an hour. Every test is a real billed call, and some plans are metered in tens a day.
* Changed: the "unavailable" warnings now say how long ago the problem happened. A minute ago and twenty hours ago call for opposite reactions and used to read identically.
* Fixed: an order held at authorization, or held before payment, could be moved to Completed by hand and would leave the review queue with the card neither charged nor released. It is put back on hold and says why.
* Fixed: a shopper whose payment was declined and who tried again was charged for a second AI review of the same basket, which overwrote the first rating and added a second note saying so.
* Changed: a reviewer's decision now records who made it and when, and orders completed without going through the review panel say who completed them.
* Changed: every check on the Scoring tab is on one grid, with its cost, force level and how often it fires in the row and its extra settings folded under a caret. Find a check by name, or show only the ones costing you customers, firing together, or switched off. Save pins itself to the window once something has changed and says how many checks changed.
* Changed: the Dashboard leads with the chart, then what is waiting for you, what enforcing would do, and what your orders say about the weights.
* Changed: the admin reads as one product: sentence case throughout, one heading style, one helper-text style, one empty state, one save button, and the manual on the same palette and fonts as the tabs, in dark mode too.
* Changed: alerts live on the Logs tab, under Alerts and Logs, since they govern every email the plugin sends.
* Fixed: the order edit screen turned dark behind WooCommerce's white boxes for anyone whose computer prefers dark mode.
* Fixed: exporting the log ignored the filters on screen.
* Fixed: an unpaid held order read "Taken in full" in the review queue, and approving it offered Approve again forever.
* Fixed: the Fraud Review page did not exist while protection was off, and the dashboard widget linked to it anyway.
* Fixed: every control can be reached and seen from the keyboard, and text on buttons meets contrast in dark mode.
* New: MightyShield now tells you what enforcing would actually do. Observe mode always recorded what it would have done; now the Shielding tab turns that into the answer you are really after — how many of your recent orders these thresholds would have refused, how many of those turned out to be fraud, and how many were real customers you would have lost. No other fraud plugin shows you the second number, and it is the one that makes a threshold a decision rather than a guess.
* New: MightyShield reports what your own orders say about your weights — which checks keep firing on orders that turned out fine, and which pairs are firing on the same orders and so charging one fact twice. On the Dashboard, and on each check on the Scoring tab.
* New: import chargebacks from a CSV. MightyShield learns from disputes automatically on Stripe and could never see them on any other processor, so the strongest signal there is never reached the scoring. Export your dispute report, upload it, and check which column it matched before anything is recorded.
* New: velocity now also counts one email identity across variations of it — dots, plus-tags and alias domains all point at one inbox, so rotating addresses no longer resets the counter.
* New: a list of parcel-forwarding addresses you want flagged. It ships empty on purpose: a bundled list of "known" forwarders is a list of real warehouses, and one wrong entry refuses every order a legitimate business places from it.
* New: billing and delivery addresses are compared. The most common fraud check there is, and it was missing. Weighted low on purpose — gifts, work addresses and parcel lockers all look like this, and the Scoring tab will tell you how often it fires on your own orders.
* New: country lists. Bar the countries you do not sell to, and mark others as worth a closer look. Both start empty; MightyShield ships no opinion about anywhere.
* New: phone checks. A US area code from a different state, and numbers from virtual-line services that cannot be used to reach anyone.
* New: a first-order check, deliberately almost weightless. Every store wants new customers; this exists so the rating can tell "new" apart from "known good", not to charge people for arriving.
* New: a hard order-total ceiling, off by default.
* Changed: "large order" now means large **for your store**. It was a fixed 500.00, which never fired on a store selling candles and fired on every order at a store selling sofas. MightyShield now works it out from your own completed orders and keeps it current. Set your own figure and yours is used instead.
* New: allow and block lists match on phone, name, postcode, city and country, not just IP addresses — and the block list on email too. Letting one trade customer through, or barring one repeat offender, no longer needs their IP address.
* New: email me when an order rates badly enough to be held. Part of the one notification switch, sent whatever MightyShield did about it, including nothing in Observe mode, which is when it is most useful. At most one an hour, and it says how many others there were.
* New: rate your past orders. A new install knows none of your customers, so nobody earns trust and no previous chargeback counts for anything until months of orders have gone by. This fills that in from the orders you already have, in the background, without touching a single one of them. It runs automatically when you finish setup, and is on the Logs tab afterwards.
* Fixed: the three network checks — data centre, VPN/proxy, and location mismatch — had never fired on any install. They were fed by ip-api.com over an encrypted connection, which that service refuses unless you pay, so every lookup failed. This also means every checkout was making a request that could take up to five seconds and was always going to fail. Both are gone.
* Changed: network intelligence now comes from a MaxMind database on your own server, using the free licence key WooCommerce already asks for under Settings > Integrations. Nothing about your customers is sent anywhere, and there is no longer any network request on the checkout path — unless you switch on the optional email-domain DNS check on the Scoring tab, which asks your own server's resolver whether the domain can receive mail. Without a key, the two remaining network checks stay quiet rather than guessing.
* Removed: the VPN/proxy check. There is no free source for it — the data is a paid MaxMind product — and a check that cannot fire should not sit on the Scoring tab with a weight you can tune. It is better to be one check shorter and honest about it.
* Changed: the location-mismatch check now compares countries only. It used to compare region as well, which was the noisier half: a shopper on a phone routes through whichever city their carrier terminates in, regularly a different state from the one they live in.
* Changed: fonts are now served from the plugin instead of Google Fonts, so opening a MightyShield screen no longer tells Google anything about you.
* Changed: MightyShield now updates through WordPress.org like any other plugin.
* New: MightyShield answers WordPress's personal data export and erase requests.
* Fixed: every checkout by a signed-in customer counted as an account change, so returning customers were charged as though their password had just been changed. Only a real change of email or password counts now.
* Fixed: approving an order that had been held after payment was undone in the same click, leaving a paid order on hold that nothing could ship. A reviewer's Approve now sticks, and so does a status you change by hand; only the payment processor's own transitions are still caught.
* Fixed: the device identity was declared and never recorded, so the one identity that survives a fraudster rotating everything else was empty on every store.
* Changed: a customer's order count is now the orders they have paid for. A run of declined cards through one mailbox used to read as a string of orders "without incident".
* Changed: a chargeback, a Fraud verdict or a run of refusals on a shared network, street address or device no longer refuses the next stranger who shares it. It counts as history, at half weight, and the reason says so.
* Changed: an order rated Banned puts its address under a day-long temporary block rather than on the permanent blocklist, which on a mobile carrier or an office had been locking out everyone behind one address.
* Fixed: on the block checkout, a shopper editing a field after a declined payment was scored again on every edit, and could be refused, with a refusal recorded against their own identities each time.
* Fixed: the network checks, the reviewer's Block and the log attributed an order to whatever address a shopper put in a request header. They now use the address MightyShield resolved.
* Fixed: the Logs tab and the dashboard chart showed times in UTC labelled as your store's time.
* Fixed: amount settings on a store that uses a comma as its decimal separator were read wrongly.
* Fixed: street names in non-Latin scripts were reduced to their house number, so unrelated neighbours shared one address identity.
* Fixed: on a host with a persistent object cache, uninstalling and reinstalling could leave the plugin running without its tables.
* Fixed: rating your past orders made every old order at an address look like last month's for thirty days.
* Fixed: with protection set to Disabled, every payment confirmation and the nightly maintenance job failed outright.
* Fixed: a good history could offset the card-testing signals — repeated declines, order and email velocity, the rate limit — in full. A regular's history now counts for at most a little against those, as it already did against every other real signal.
* Fixed: a card a reviewer had marked as fraud, or one declined repeatedly, was ignored when it came back on a fresh email and address. Its history is now read and acted on.
* Fixed: a hold after payment triggered by the card check arrived after the payment had already gone through and never actually held the order.
* Fixed: on the classic checkout, a card tester working one cart through many cards counted as one decline. Each attempt now counts.
* Fixed: a chargeback could be erased by a reviewer confirming the same order as fraud; the stale Clean verdict that led them there is now cleared when a chargeback arrives.
* Fixed: a checkout request that sent the email field as a list instead of text crashed the request on PHP 8 rather than being refused, which a blocked visitor could trigger on purpose.
* Fixed: on Stripe, holding a zero-total order (a free trial, a saved card) sent a capture instruction Stripe rejects for that kind of payment, so the checkout MightyShield had decided to hold failed instead.
* Fixed: on a store keeping orders in the posts table, the nightly pass that credits settled orders worked through them in creation order rather than oldest-settled first.
* Changed: the Stripe plugin version that dispute import, card checks and decline signals need is now stated, and MightyShield says so on its own screens when the installed one is older.
* Fixed: an order a bank-transfer or cheque customer had not yet paid for was offered Approve in the review queue, and Approve marked it paid.
* Fixed: the card fingerprint never accrued a paid order, so a returning card could never vouch for anyone.
* Changed: an ordinary decline costs a card a third of what a fraud-shaped one does, each decline counts once however often the processor repeats it, and subscription renewals do not count at all.
* Changed: the store-wide card-testing signal is a small nudge, as its description always said, rather than a level change on its own; and declines on orders the checkout never saw, such as renewals, no longer feed it.
* Changed: the per-address decline, rate-limit and temporary-block counters treat an IPv6 /64 as one address.
* Changed: rating an order rejected outright when both its delivery address was busy and it differed from the billing address. Those two facts about one parcel are now charged once, so a first gift to a dorm or office is held and looked at rather than refused.
* Fixed: WooCommerce's own "Remove personal data" left MightyShield's copy of the address, the AI's reasons and the order's log entries in place.
* Fixed: the setup walkthrough, when opened again, landed on its last page and restarted the back-catalogue rating from scratch.
* Fixed: risk-level thresholds typed out of order made a level unreachable; they are now kept in order on save.
* Fixed: the checkout timer's token could be reused within a session; it is spent on first use.
* Fixed: the "Email me" switch on the AI tab now says what it governs, and the recipient list is no longer hidden while other alerts still use it.
* Fixed: several copy corrections — the check count, the Banned row, the failed-payments description, the block-checkout firewall note, and the privacy-policy text, which said details were sent to MaxMind. They never are.

= 2.2.0 =
* Changed: everything now happens in one order, and it is the order you would expect. An order is scored, then reviewed by AI if you use it, then acted on, then created. Before this, half the scoring ran after the order already existed, which is after the last moment anything can be refused — so the decision to turn a checkout away was made on half the evidence, and the other half could only change what happened to an order that had already gone through.
* Changed: every check now only scores. Nine settings used to let an individual check refuse an order on its own, around the risk levels rather than through them, and eight of those settings had no screen you could reach. Scoring is set in two places, Scoring and AI Review; what happens to a score is set in one, Shielding. Nothing else decides anything.
* Changed: the Blocking tab is now called Shielding.
* New: Reject is offered as an action on any risk level, so you can refuse an order outright before it is created rather than holding it afterwards.
* New: what your payment processor says about the card — whether the billing address matched, whether the security code matched, whether it was prepaid, its own fraud rating, and where the card was issued — are five checks on the Scoring tab with costs you control. They used to be a single checkbox that held an order when two of them failed, with no way to see what it weighed or to disagree with part of it. The defaults do exactly what that checkbox did.
* New: Send to review on the AI Review tab. Pick the risk levels worth a second opinion. Rejected can now be one of them: the review happens before the refusal, so a model can rescue an order the checks were too harsh on. Orders stopped by a single decisive check are never sent, because the model cannot overturn those and the call would be wasted.
* New: a checkout that MightyShield refuses is now remembered. Every record it kept required an order to exist, so it only ever learned from the orders it let through — somebody refused fifty times arrived at the fifty-first looking like a stranger.
* Fixed: an order you released from Fraud Review could never afterwards record a chargeback, a refund, or anything else. That is exactly the population where being wrong matters most — the orders MightyShield flagged and you overruled — and it was also the only population the tuning report exists to measure. Your judgement still stands; a chargeback now updates the record anyway.
* Fixed: a card was recorded but never read. A fraudster reusing a card behind a fresh email and a fresh address scored as a stranger while that card's chargeback sat in the table.
* Fixed: an order that completed and was later charged back was counted as both, so a card that had just cost you a dispute still carried a completed order in its favour.
* Fixed: re-rating an order from the admin counted as another order from that customer, inflating the count that decides whether they are trusted and the one shown to the AI.
* Fixed: a customer's reputation could run away in both directions. Thirteen ordinary retail refunds over several years was enough to mark someone as a known bad customer permanently, with nothing wrong with them.
* Fixed: the customer history tables were the only ones the daily cleanup never touched, so they grew without limit. Old, clean records with nothing linked to them are now cleared out after a year, which you can change or switch off on the Logs tab. Anything carrying a chargeback, a refund, a fraud verdict or a refusal is kept.
* Fixed: on the block checkout, order velocity was never counted at all, so two of the velocity checks could not fire on it.
* Fixed: a mismatched timezone temporarily barred the address it came from. That is a VPN, a traveller or an expat far more often than a bot, and the setting that caused it shipped switched on.
* Fixed: the manual quoted five limits that had been relaxed in 2.1.1 and never updated, so it advertised thresholds five times tighter than the ones actually in use.
* Fixed: the Risk levels and Scoring tables were sized by their columns rather than by the panel holding them, leaving a gap down the right-hand side.

= 2.1.1 =
* Fixed: choosing "Disabled" for protection broke every WordPress admin page, and the only way back to the setting was the admin page it had just broken. Recovering needed database access.
* Fixed: Observing mode did not observe. A dozen checks refused customers outright whatever the mode was set to, so a store you believed was only watching was still turning people away. Observing now means what it says: orders are rated and recorded and nobody is refused.
* Fixed: one chargeback marked the whole network an order came from, so unrelated shoppers who happened to share an internet provider were refused and permanently blocked. The same breadth also handed out trust: a few cheap orders from one network vouched for everyone on it. Networks and shared addresses now count as history, and no longer decide an order by themselves.
* Fixed: five declined payments from one address blocked that address for a full day and refused every order from it. A shopper working through three cards, or anyone sharing a mobile or office connection, could trigger it. A temporary block now costs an order trust instead of refusing it, and lasts an hour.
* Fixed: the limits on checkout attempts, orders and email addresses per address were far too tight for any connection shared by more than one person. Existing stores are moved to the new values unless you had changed them.
* Fixed: saving the Blocking tab before setting up AI review switched AI review off for every risk level, permanently and silently, so turning it on later reviewed nothing.
* Fixed: customers in the US Virgin Islands, Northern Mariana Islands, Micronesia, the Marshall Islands and Palau were refused at checkout because their postal codes were mapped to the wrong territory.
* Fixed: on a store using the newer block checkout, the Store API firewall could close the cart and the checkout to every customer. It now recognises which checkout your store uses.
* Fixed: the bot challenge's safety valve could be tripped on purpose by anyone, disarming the challenge across the whole site. It now needs failures from several different networks and only affects the form they happened on.
* Fixed: on the block checkout, leaving the bot challenge or device data out of a request cost nothing, while leaving it out of the classic checkout cost trust. The same order is now judged the same way on both.
* Fixed: an allowlist entry for a user role could be added but never removed. It exempts everyone in that role from every check, so undoing it needed database access.
* Fixed: approving or blocking an order from the second page of Fraud Review dropped you on the single order screen and hid the result.
* Fixed: a first-time customer whose order tripped nothing at all was still flagged for review, filling the queue with orders that had nothing wrong with them.
* Fixed: an order from a company VPN was treated as much more suspicious than it deserves, which on its own could hold a legitimate first order.
* Fixed: a single anonymous request could raise a red "your bot challenge is broken" warning and email you about it on a store where nothing was wrong.
* Fixed: eight settings that decide whether a check refuses an order or merely notes it had no screen at all, and three of them were set to refuse. They now sit beside the check they govern on the Scoring tab.
* Fixed: several screens described behaviour the plugin no longer had, including the Blocking tab telling you front-end checks did not work on the block checkout.
* Fixed: typing a currency symbol into an amount, like "$500", stored it as zero. A high-value threshold of zero treats every order as high value, and nothing said so. Amounts and scores now accept what people actually type and are kept inside sensible bounds.
* New: the Bot challenge panel now tells you what the challenge has been doing, instead of only what it is set to. How many visitors it turned away, how many it could not judge either way, and whether it has stopped refusing anyone on a form because the keys look wrong.
* New: the action for each risk level now says what happens to the customer's money, which is the real difference between the three kinds of hold.
* Fixed: an order held by the block checkout showed a vague reason in Fraud Review where the identical order from the classic checkout showed a clear one.
* Fixed: three of the four ways a shopper gets temporarily blocked left nothing in the Logs, so there was no way to find out why somebody could not check out.
* Fixed: the Logs filter could not select MightyShield's own "needs attention" events, which are the ones worth finding.
* Fixed: exporting the log ignored the filters you had just set and handed back everything.
* Fixed: a message asking you to go and check something in your payment processor was styled as though it were good news.
* Fixed: the Scoring and Blocking tables overflowed their panel on smaller laptop screens.
* Fixed: in some translations the Remove button on the allowlist silently stopped working.
* Fixed: the manual's table of what each rating means printed fixed numbers, so it became wrong the moment you adjusted a threshold. It now reads your actual settings.
* Fixed: the warning before switching scoring profile did not mention that it also switches every check back on, including any you had deliberately turned off.
* Fixed: the Refusals panel said refusals never tell the customer what tripped. That is true of refusals from the rating, and not of an individual check like a mistyped postcode, which says so on purpose.
* Removed 150 lines of duplicated scoring code that nothing called and that had already drifted from the version actually in use.

= 2.1.0 =
* New: a setup walkthrough the first time you activate MightyShield. Five short steps that explain what it does before asking you to decide anything, and leave the store observing rather than enforcing. Existing stores never see it. You can run it again from the documentation page whenever you want.
* Fixed: signing in from the My Account page failed with "we could not verify that you are a person", while the same details worked on the normal WordPress login screen. My Account shows the sign-in and registration forms together, and the two were sharing one setting between them, so the sign-in form's check was being made out to the registration form. Each form now carries its own. This affected every store using the My Account page for sign-in.
* Fixed: changes to MightyShield's front-end scripts were not reaching visitors who had been to the site before, because the files were labelled with the plugin version rather than their own. A fix could be live on the server while browsers kept running the old file. All scripts and stylesheets now label themselves.
* Fixed: when the bot challenge provider rejects something, the log now records the provider's own reason and the domain it believes your store is on, instead of only "not genuine". Those two facts are the difference between a key set up for the wrong domain and a real bot, which otherwise look identical.
* New: if the bot challenge refuses a run of visitors without a single one passing, MightyShield now treats that as its own fault rather than an attack, stops refusing people, and emails you. One success puts it straight back. A misconfigured key should cost you a warning, not every customer.
* Fixed: a brand new install was shown a notice about a default that "changed on upgrade", on a store that had never been upgraded. Fresh installs no longer run any of the old upgrade steps.
* Fixed: activating MightyShield rewrote parts of its own database tables every single time, including five changes the database refused outright and logged as errors. On a store with a long history that was a needless rebuild of large tables on every activation. Activation now leaves the tables alone unless something has genuinely changed.

= 2.0.1 =
* Fixed: on the classic checkout, "authorize and hold" charged the card in full instead of only reserving the funds, while the order note said the card had not been charged. This affected every payment processor. Authorizations are now held as intended, and the order says what actually happened to the money.
* Fixed: a successful capture from the order screen was reported as a failure, leaving the order on hold after the money had already been taken.
* Fixed: an order that was charged and then held could be described as merely authorized, and blocking it issued a silent refund while the screen said nothing had been taken.
* Fixed: releasing an authorization that the processor did not confirm no longer cancels the order. It stays on hold with a note telling you to check the authorization in your processor dashboard, because cancelling an order whose funds may still be reserved helps nobody.
* Fixed: password reset on the My Account page showed no bot challenge but refused every request anyway, locking real customers out of their own accounts. The challenge now renders there, and more importantly, MightyShield will never refuse somebody a challenge they were never shown.
* Fixed: a bot challenge with a site key but no secret key used to fail every single block-checkout order. It now stays out of the way until both keys are in place.
* Fixed: the bot challenge could lose a race with its own provider script on the login, registration and password reset forms, so the box never appeared. It now waits for the provider instead of giving up.
* Fixed: pressing Place order or Log in a second time was treated as a bot. Both Cloudflare and Google accept a challenge token only once, so a shopper retrying after a declined card, or anyone correcting a typo, sent a token that had already been spent and was refused. The browser now fetches a fresh one, and a spent token no longer counts against anybody.
* Fixed: the same applied to anyone who took more than two minutes over a form, because the token had quietly expired.
* Fixed: a shopper whose browser could not load the challenge at all, through an ad blocker, a company network or a provider outage, was refused with no box on screen and nothing to solve. That can no longer refuse anyone.
* Fixed: a low reCAPTCHA score no longer locks anybody out of their own account. reCAPTCHA v3 returns a probability rather than a verdict, and real customers on a VPN, a company network or a new site key score low routinely. It still counts against an order at checkout, where you can review it.
* New: the reCAPTCHA minimum score is now yours to set, on the Scoring tab beside the signal it governs. It was fixed at 0.5.
* New: a separate score for a challenge that could not be confirmed, kept apart from one that was actually failed. Only a real failure can reject an order on its own.
* Fixed: the log recorded every one of these as "Bot challenge failed", so there was no way to tell a card tester from a customer retrying a payment. It now records which of them it was.
* Fixed: signing in from the My Account page failed with "we could not verify that you are a person", while the same details worked on the normal WordPress login screen. My Account shows the sign-in and registration forms together, and the two were sharing one setting between them, so the sign-in form's check was being made out to the registration form. Each form now carries its own. This affected every store using the My Account page, which is most of them.
* Fixed: when the challenge provider rejects something, the log now records the provider's own reason and the domain it thinks your store is on, instead of only "not genuine". Those two facts are the difference between a key registered for the wrong domain and a real bot, which otherwise look identical.
* New: if the challenge refuses a run of visitors without a single one passing, MightyShield now treats that as its own fault rather than an attack, stops refusing people, and emails you. One success puts it straight back to normal. A broken key should cost you a warning, not every customer.
* Fixed: Smarty address verification returned HTTP 401 on every call because credentials were sent in a form Smarty does not accept. Address verification works again.
* Smarty and AI errors now tell you what actually went wrong. Rejected credentials, an exhausted subscription, a rate limit and an outage are four different problems needing four different responses, and they used to arrive as the same bare status code with advice that was wrong for three of them.
* New: a Test connection button for Smarty and for AI. It makes one real call using your saved credentials and tells you what came back. For Smarty it also works out which way this particular server can send credentials, and keeps it.
* New: Smarty and AI warnings can be dismissed once you have dealt with them. If the problem is still there, the next failed call brings the warning straight back.
* Fixed: a warning about rejected credentials disappeared the moment you cleared the credentials it was warning about, which read as though the problem had been fixed.
* Fixed: a Smarty or AI warning could stay on screen for several minutes after the service had recovered.
* The protection status bar now appears on every MightyShield page rather than only the Dashboard, so it is always clear whether ratings are being enforced, observed or ignored.
* Fixed: the dark theme escaped onto the WordPress dashboard and the orders list, where it painted pale text onto a white background.
* The whole-page Save button on Scoring and Blocking now sits at the foot of the page instead of inside a card.

= 2.0.0 =
* MightyShield now appears on the order itself. Open any order and the right-hand column shows its trust rating, the checks that tripped and what each one cost, and whatever action that order needs. Orders placed before MightyShield was installed can be rated from the same panel.
* Tell MightyShield how an order turned out with a Clean or Fraud verdict, and it weighs your answer against future orders from the same customer, device, address or network. Change your mind at any time: switching the verdict takes back whatever the previous one did to that customer's standing.
* Approve and Block now do the right thing for what actually happened to the money, read from your payment processor rather than from what MightyShield asked it to do. An order held on an authorization captures or voids; one held after payment moves to Processing or is cancelled with refund instructions; one held before payment sends the customer back to pay.
* A new Rating column on the orders list, so you can see at a glance which of a hundred orders is worth opening.
* The Fraud Review queue is rebuilt. It now says why each order is held and what happened to its money, and Approve and Block work directly from the list, so clearing ten held orders no longer means opening ten orders.
* A MightyShield widget on the WordPress dashboard: whether protection is on, the last 7 days of activity, and how many orders are waiting for you.
* Fixed: the Fraud Review queue could time out and fail to load on stores with only a few dozen orders.
* Fixed: AI review was rejected by the provider on every request and silently stopped reviewing orders. Failed reviews now report what the provider actually objected to instead of only a status code.
* Fixed: reCAPTCHA v3 could never succeed on the block-based checkout, which would have refused every order the moment it was switched on.
* New: MightyShield now warns you when the Store API firewall is set in a way that closes a block-based checkout to your customers. That combination previously took a store offline with nothing anywhere to say why.
* Rewrote the built-in documentation against the plugin as it actually is. It now covers every setting, including twelve that were not documented at all, and a Payment section explaining why the same risk level can do different things on different orders.

= 1.9.0 =
* Reorganised the settings screens around how an order is actually judged. Each check's own settings now sit on its row on the Scoring tab, alongside what it costs and how often it fires, so configuring a check and deciding what it is worth are no longer two different pages. Firewall, Allowlist and Blocklist are now one Access tab, and a new Payment tab shows what each of your payment methods can and cannot check. Old bookmarks still work and no settings were changed.
* Cloudflare Turnstile now works on the block-based checkout, not just the classic one. The widget appears just above the Place Order button, and if it cannot load for any reason the order goes through rather than being stopped.
* Card checks now work on Square, Authorize.Net and Braintree as well as Stripe. When a payment succeeds but the billing address or security code did not match the card, the order is flagged for review before it ships — previously only Stripe stores got this, and these gateways only mentioned it in an order note when their own fraud filter had already caught it.
* Payment methods MightyShield does not recognise are handled gracefully rather than ignored: those stores get everything except the card checks and the extra card verification, and nothing breaks.
* Log entries now record which order they belong to, and the trust rating at the time, so you can trace an event back to the order instead of matching on address and timestamp by eye.
* The hidden bot trap now works on the block-based checkout too. It previously only existed on the classic checkout, because there was no server-rendered form to put it in.
* Rewrote the built-in documentation, which still described how the plugin worked two versions ago.
* Security: a whitelisted email address no longer exempts anyone who simply types it at checkout. Previously, anyone who learned or guessed an allowlisted address could enter it and bypass every check in the plugin. An email now only grants an exemption to someone signed in to the account that owns it; whitelist the IP, user or role instead for anyone else. Attempts to use an allowlisted address without being signed in are recorded in your logs.
* Security: fraud checks now run on the block-based checkout by default. They previously shipped switched off, so stores using WooCommerce's newer checkout had the firewall and none of the fraud checks. Existing stores are switched on during the update and told so once.
* Velocity counters moved out of temporary storage that a caching plugin could clear at any moment, which could silently switch off velocity detection exactly when a burst of orders was filling the cache.
* IP lookups now use an encrypted connection, and API credentials for Smarty and Google Gemini are sent as headers rather than in the address, where they end up in server and proxy logs.
* Added an option to keep customers' personal details out of AI reviews. The review still sees the email domain, whether the address looks plausible, the town and postcode and the network the order came from — but not the street address, mailbox name, phone number or exact IP.
* Added a unified trust rating. Every order is rated from 1 to 100 — 100 totally trustworthy, 1 as bad as it gets — and every protection layer now spends trust instead of deciding block/flag on its own, so several weak signals can combine into a strong verdict rather than producing separate order notes that nobody reads. An unknown customer starts as Monitored, not Trusted: the top of the scale has to be earned with a clean history.
* Added a six-band response ladder — Trusted, Monitored, Challenged, Detained, Rejected, Banned. Detained, Rejected and Banned orders never reach the payment processor, which keeps spam and card-testing orders off your merchant account's decline and fraud ratios.
* Added persistent identity memory. Email (with Gmail aliases collapsed), phone, address, device and IP network are remembered across orders and linked to each other, so a fraudster who changes one detail is still recognised. Values are hashed with a per-site key — no readable customer data is stored.
* Added per-signal tuning: every signal has a weight, and can optionally force a band on its own regardless of the total score.
* Enforcement is off by default. New installs and upgrades run in observation mode, recording what band each order would have landed in so you can tune thresholds against your own traffic before anything is enforced.
* Refusals no longer announce themselves: the message is generic, varies between attempts, and is delayed, so automated card testing can no longer use the response to work out what tripped.
* Added a step-up challenge for borderline orders: where the payment method supports it, additional card verification (3-D Secure) is requested instead of blocking. Genuine cardholders complete their bank's prompt and the sale goes through; someone using a stolen card cannot, and liability for the chargeback moves to the card issuer. Payment methods that cannot do this are unaffected and say so plainly on the order.
* Added outcome learning. Refunds, chargebacks, completed orders and your own "Report as fraud" decisions are now remembered against the customer, device, address and network behind the order, so the next order from any of them is judged with hindsight. Includes a "Report as fraud" bulk action on the Orders screen, which also works on orders placed before this update.
* Added payment-instrument checks for Stripe. When a payment succeeds but the billing address or security code did not match the card, the order is flagged for review before it ships — a common sign of a stolen card. Orders failing both are held automatically. Stripe's own risk rating and prepaid-card use on high-value orders are read too. Requires Stripe webhooks to be configured.
* Orders held or flagged for any of these reasons now appear together in the Fraud Review queue.
* AI review now returns a structured verdict — a 1-100 trust rating, an allow/review/deny call, and written reasons — instead of a bare number scraped out of a sentence. The reasons appear on the order, so you can see why an order was held rather than just that it was.
* AI review is now sent everything MightyShield already worked out: which checks fired, what each cost, what is known about the customer, the device, the address and the network, and how old the account is. Previously it was asked to judge an order with less information than the plugin already had.
* AI review can now run just after checkout instead of during it, so customers never wait on the AI provider and nobody who can place an order can run up your API bill. Recommended, and now the setting to reach for unless you rely on reserving funds without taking them, which has to happen during payment.
* Added a daily limit on AI reviews. Once reached, orders carry on as normal without a review and a note is added to your logs.
* Fixed a crash at checkout whenever the AI provider was unreachable, rate limited, or misconfigured. The failure was supposed to let the order through quietly and instead brought down the checkout — the opposite of what was intended, and it affected 1.8.0 and 1.8.1.
* AI review now runs where it can change the outcome. Known-good customers and already-decided orders are skipped, concentrating spend on the genuinely ambiguous ones. Reviewing every order remains an option.
* Disposable email detection now uses a maintained list refreshed daily, instead of ~49 domains frozen at release. The built-in list stays as a fallback, and a failed or malformed download never replaces a good list.
* Added an email deliverability check: an address at a domain that cannot receive mail at all is flagged. Domains with no MX record but a valid A record are treated as deliverable, because they are — plenty of small legitimate businesses are set up that way.
* Added protection either side of the checkout, which previously had none: coupon-code guessing, repeated failed logins, bursts of new accounts from one address, and orders from accounts created moments earlier. All of it feeds the order's trust rating.
* Added checkout behaviour checks that tell a person from a script: whether form fields were filled without anyone typing, pasting or using autofill, and whether the browser's own description of itself holds together. Tuned to leave real customers alone — mobile taps, password managers, keyboard-only shoppers and low-spec machines all pass untouched.
* Fixed device recognition, which previously identified a rough demographic rather than a device: thousands of ordinary customers shared one signature, so repeat-device limits flagged real shoppers and could be sidestepped by resizing a browser window.
* The classic and block checkouts now share one collector, so a check cannot be avoided by using the other checkout.
* Added datacenter, proxy/VPN and network-operator detection to IP lookups.
* Fixed the IP location signal never firing for first-time visitors, because their address was only ever cached after they had already been blocked.
* Fixed log cleanup silently never running on stores with the Store API firewall switched off, which let the log table grow without limit.

= 1.8.1 =
* Added a Fraud Review screen under WooCommerce → Orders (shown only when AI Detection is enabled) that lists every order the AI flagged and is still waiting on, with a count badge on the menu item — a dedicated queue instead of hunting for held orders one at a time.
* The admin theme now follows your operating system's light/dark setting by default, with a System / Light / Dark toggle so you can override it.
* Documented AI Detection in the built-in Documentation, including where to get an API key for each provider (Anthropic, OpenAI, Google Gemini).

= 1.8.0 =
* Added AI Fraud Detection: optionally send orders to an AI model (Anthropic Claude, OpenAI, or Google Gemini) for a 1–10 fraud rating; low-rated orders are held On hold for review with a per-order Approve/Deny panel, an optional authorize-only hold on supported gateways, and admin email alerts. Off by default.
* Added block-based (Store API) checkout support: the server-side fraud checks — disposable email, order amount, address validation, ZIP/State, velocity, and rate limiting — now run on the block Checkout via the Store API, blocking or flagging per each layer's existing settings.
* Added a Firewall mode setting: "Classic checkout" (block all non-whitelisted IPs from the Store API, as before) or "Block/One-page checkout" (allow real shoppers, block only blocklisted IPs) so block-checkout stores are not locked out.
* Added front-end checks to the block Checkout: checkout timing, device fingerprinting, and Google reCAPTCHA v3 now ride along with the Store API request and are verified server-side, honoring each layer's block / flag / notify action.
* Removed Test Mode (added in 1.7.0): the admin-bar force-trip toggle has been retired. Its per-user settings and log entries are cleaned up automatically on upgrade.
* Note: on block checkout the honeypot and Cloudflare Turnstile are not evaluated — both require a rendered field/widget that the React Checkout block does not provide. Use reCAPTCHA v3 for a bot challenge on block checkout, or classic/one-page checkout for the full set.

= 1.7.0 =
* Added Test Mode: a toolbar (admin bar) toggle that lets shop managers exercise the protection layers against their own checkout, with per-layer "force trip" controls and a Simulate (log-only) vs Enforce switch. State is per-user and never affects real customers.
* Fixed One Page Checkout: Device Fingerprinting no longer interferes with the AJAX order review — the collector now loads wherever the checkout form renders (not only on standard checkout pages), renders a single field, refreshes after order-review updates, and never runs during the review refresh.
* Hardened the bot challenge: reCAPTCHA v3 tokens are kept fresh and re-issued after checkout errors; Cloudflare Turnstile resets its single-use token on a failed attempt so retries work; the challenge now loads on shortcode/one-page checkouts; and a misconfigured secret key now fails open with an admin notice instead of silently blocking every checkout.

= 1.6.0 =
* Added IP location intelligence (city, region, country, organization) via ip-api.com, cached in a new table so each IP is only ever fetched once.
* Dashboard automatically enriches the top blocked IPs on load (missing IPs only, in a single batched request) and shows their location and network.
* Added a "Get IP" button in the Logs event drawer that fetches and stores IP data on demand without a page reload; cached data loads automatically on future views.
* Log cleanup now also drops cached IP data for IPs no longer present in the log.
* Made the events trend chart interactive: hover tooltips, and switchable 24-hour / 7-day / 30-day ranges (defaults to 30 days).
* Fixed IPv6 display: no longer overlaps the bar in Top blocked IPs or the Endpoint column in the logs; capitalized the "Top blocked IPs" heading.

= 1.5.0 =
* Redesigned the admin interface: a modern card-based layout, a plugin header, and a light/dark theme toggle saved per user.
* Rebuilt the Dashboard with a protection-status hero (with a quick on/off toggle), a 7-day events trend chart, refreshed stat cards, and a top-blocked-IPs list.
* Rebuilt the Logs screen with search, date-range and action filters, an event-detail drawer, row selection with bulk actions (block / whitelist / delete), and CSV export.
* Restyled every settings tab to match the new design system.

= 1.4.0 =
* Added a built-in Documentation tab that explains every setting and how to set the plugin up.
* Whitelist now applies to every protection — a whitelisted IP, user, or email bypasses all blocks and flags (previously only the Store API firewall honored the whitelist).
* Whitelist entries can now be an IP/CIDR, a WordPress user, a user role, or an email address. Whitelisting a role exempts every user in it.
* Added one-click "whitelist" links (IP, email, and user) in the event logs.
* Logs now capture the logged-in customer's user ID for after-the-fact whitelisting.
* Whitelisted IPs are never treated as temporarily blocked, even if a temp-block was set earlier.

= 1.3.0 =
* Capture request forensics (user agent, billing email, request URI) in the event log for spam-cluster analysis.
* Stopped auto-whitelisting the DNS-resolved site IP (a CDN/proxy edge IP behind Cloudflare) and added a cleanup migration to remove legacy entries.
* Added one-time upgrade migrations that run when the plugin version changes.

= 1.2.0 =
* Added configurable action (block / flag / flag + notify admin) to the honeypot.
* Added checkout timing detection — an HMAC-signed token flags/blocks implausibly fast (automated) submissions; defaults to Flag for safe rollout.
* Added configurable action (block / flag / flag + notify admin) to device fingerprinting; a missing fingerprint is only ever flagged, never blocked.
* Added device velocity limiting — rate-limits checkout by device signature independent of IP to counter VPN/IP rotation.
* Added a bot challenge (Cloudflare Turnstile or Google reCAPTCHA v3) at checkout with block / flag / notify action.
* Added a persistent IP blocklist with CIDR support and a dedicated admin tab.
* Added a one-click "block" link in the logs to add an IP to the blocklist.

= 1.1.2 =
* Fixed settings on other tabs being cleared when saving a single tab.

= 1.1.1 =
* Fixed admin settings page inaccessible when plugin protections are disabled.

= 1.1.0 =
* Added Smarty USPS address verification for US billing addresses.
* Added ZIP/State mismatch detection as a no-API fallback and standalone validator.
* Added honeypot hidden field for bot detection at checkout.
* Added device fingerprinting to detect automated browsers and timezone/country mismatches.
* Added Settings link on the plugins page.
* Smarty API automatically falls back to ZIP/State check on token exhaustion or API errors.

= 1.0.0 =
* Initial release.
* Store API firewall with IP whitelist and CIDR support.
* Auto server IP detection on activation.
* Checkout rate limiting with configurable thresholds.
* Velocity detection for rapid-fire orders and email rotation.
* Failed payment tracking with temporary IP blocking.
* Disposable email domain blocking (160+ domains).
* Suspicious order amount validation (block/flag/notify modes).
* Score-based address validation with configurable sensitivity.
* Admin dashboard with stats, log viewer, and CSV export.
* Daily cron cleanup of expired data.
