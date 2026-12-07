# PrestaShop

`network-services-pentesting/pentesting-web/prestashop.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/prestashop.md)

> PrestaShop e-commerce platform exposing a back-office XSS->CSRF->module-upload RCE chain, local DB credential files, and an unauthenticated ps_checkout ExpressCheckout session-takeover (CVE-2025-61922).

## Fire when you see (fingerprints)
- PrestaShop storefront/back-office markers; versions 1.7.x and 8.x
- Config files app/config/parameters.php (1.7+) or config/settings.inc.php (older)
- ps_checkout module installed
- Endpoint POST /module/ps_checkout/ExpressCheckout
- ps_checkout version >=1.3.0 <4.4.1 or >=5.0.0 <5.0.5 (vulnerable range for CVE-2025-61922)


## Detection
- Identify an existing back-office XSS to seed the CSRF chain
- Check read permissions on app/config/parameters.php / config/settings.inc.php when local access is authorized
- Probe POST /module/ps_checkout/ExpressCheckout unauthenticated with a crafted JSON payload containing orderID and a target email
- Observe that the storefront session is bound to the victim customer even when the endpoint returns 500


## Exploitation
- PrestaXSRF: convert an authenticated admin's back-office XSS into a CSRF that drives PSUploadModule() to upload a malicious module -> persistent code execution
- CVE-2025-61922: unauthenticated POST to ExpressCheckout controller supplying order.payer.email_address; ExpressCheckoutAction calls CustomerAuthenticationAction which does customerExists(email) then context->updateCustomer(new Customer(id)) with no password/token check
- Harvest DB credentials (database_user/database_password) from parameters.php for DB access


## Escalation
- Back-office XSS -> CSRF module upload -> persistent RCE on the store
- ExpressCheckout session switch -> victim storefront account access -> PII disclosure and purchases via the account's stored payment methods
- DB credentials -> access to customer records / historical settings in the database or backups


## Bypasses
- Endpoint returning 500 still commits the customer-context switch (error does not roll back the takeover)
- Only orderID is validated; identity of the supplied payer email is never verified


## Payloads
```
POST /module/ps_checkout/ExpressCheckout HTTP/1.1\nHost: <target>\nContent-Type: application/json\n\n{"orderID":"1","order":{"payer":{"email_address":"victim@example.com"}}}
```


## Tools
- nowak0x01/PrestaXSRF


## Notes
- CVE-2025-61922 fixed in ps_checkout 4.4.1 and 5.0.5; admin accounts are separate and not affected by this storefront flow
- A DB credential does not itself imply an OS login
- Attacker only needs any registered customer email to take over that customer's session


## Related
- pentesting-web/xss-cross-site-scripting/
- pentesting-web/csrf-cross-site-request-forgery.md

