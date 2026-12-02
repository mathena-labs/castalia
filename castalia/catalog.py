"""Plain-language copy for every check. The report and `castalia explain` share this text."""

from __future__ import annotations

from dataclasses import dataclass

from castalia.models import Severity

EMAIL = (
    "The company that hosts your email. If they ask you to add a DNS record, "
    "the company that hosts your DNS can publish it."
)
WEB = "The company that hosts your website, or whoever edits the site."
DNS = "Whoever edits your DNS records. That is often your web host or a DNS company."
REGISTRAR = "The company you bought the domain name from."


@dataclass(frozen=True)
class Copy:
    id: str
    kind: str
    severity: Severity
    title: str
    why: str
    fix: str
    who: str


def _c(
    check_id: str,
    kind: str,
    severity: Severity,
    title: str,
    why: str,
    fix: str,
    who: str = "",
) -> Copy:
    return Copy(check_id, kind, severity, title, why, fix, who)


CATALOG: dict[str, Copy] = {
    item.id: item
    for item in [
        _c(
            "CASTALIA-SPF-001",
            "fail",
            Severity.HIGH,
            "No SPF record is published",
            "SPF is a public list of the servers allowed to send mail for your domain. "
            "Without it, inbox providers have little reason to doubt a stranger who sends mail as you.",
            "Ask your email host to publish one SPF record, a TXT record on your domain that starts with "
            "v=spf1 and ends with -all. Send them this: \"Please add an SPF record that names only the "
            "services that send mail for us, and end it with -all.\" Include your website, invoices, and "
            "newsletter tool if they send mail too.",
            EMAIL,
        ),
        _c(
            "CASTALIA-SPF-002",
            "fail",
            Severity.CRITICAL,
            "Your SPF record allows anyone to send mail as you",
            "The term +all means every other server on the internet is allowed to send mail for your domain. "
            "Spammers can use your name, and you have asked inboxes to trust them.",
            "Ask your email host to replace +all with -all after they confirm every service that really sends "
            "your mail is listed. Send them this: \"Our SPF record ends in +all. Please change it to -all once "
            "our real senders are included.\"",
            EMAIL,
        ),
        _c(
            "CASTALIA-SPF-003",
            "fail",
            Severity.HIGH,
            "Your SPF record does not tell inboxes what to do",
            "The term ?all means \"no opinion\" about everyone else. A stranger can still send mail as you, "
            "and receivers are not asked to treat it as suspicious.",
            "Ask your email host to change ?all to -all after your real senders are listed. "
            "Send them this: \"Please replace ?all with -all on our SPF record.\"",
            EMAIL,
        ),
        _c(
            "CASTALIA-SPF-004",
            "fail",
            Severity.MEDIUM,
            "Your SPF record only soft-fails strangers",
            "The term ~all means \"this sender looks unauthorized, but you may still deliver the message.\" "
            "Many fake messages still arrive. -all asks receivers to reject them.",
            "When you are sure every real sender is listed, ask your email host to change ~all to -all. "
            "Send them this: \"Please change our SPF record from ~all to -all.\" "
            "If a newsletter or shop tool sends mail for you, add it before you make that change.",
            EMAIL,
        ),
        _c(
            "CASTALIA-SPF-005",
            "fail",
            Severity.HIGH,
            "More than one SPF record is published",
            "A domain is supposed to have one SPF record. When two are published, many receivers ignore both, "
            "which leaves you with no list at all.",
            "Ask your DNS host to delete the extra TXT record and leave a single line that starts with v=spf1. "
            "Send them this: \"Please merge our SPF TXT records into one.\"",
            DNS,
        ),
        _c(
            "CASTALIA-SPF-006",
            "fail",
            Severity.HIGH,
            "Your SPF record asks DNS to do too much work",
            "Receivers stop reading an SPF record after 10 DNS lookups. Past that, they treat the record as an "
            "error and may ignore your list. Castalia counted the lookup terms written in the record. "
            "It did not chase include: chains, so the real number can be higher.",
            "Ask your email host to shorten the record: drop old tools, and avoid ptr. "
            "Send them this: \"Our SPF record has more than 10 lookup terms. Please bring it under the limit of 10.\"",
            EMAIL,
        ),
        _c(
            "CASTALIA-SPF-007",
            "fail",
            Severity.MEDIUM,
            "Your SPF record never says what to do with everyone else",
            "An SPF record should end in -all, which means \"and nobody else.\" Without an all term, receivers "
            "are left to guess about servers you did not name.",
            "Ask your email host to add -all at the end once your real senders are listed. "
            "Send them this: \"Please end our SPF record with -all.\"",
            EMAIL,
        ),
        _c(
            "CASTALIA-SPF-OK",
            "pass",
            Severity.INFO,
            "SPF names your mail servers and rejects everyone else",
            "Receivers can see which servers may send mail for you, and the record ends in -all.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-DMARC-001",
            "fail",
            Severity.HIGH,
            "No DMARC record tells inboxes what to do with fake mail",
            "DMARC is a note you publish so other companies know what to do when a message claims to be from you "
            "but fails SPF or DKIM. Without it, a stranger can often send mail that looks like yours.",
            "Ask your email host to add a DMARC record. Send them this: \"Please publish a TXT record at "
            "_dmarc.ourdomain with v=DMARC1; p=none; rua=mailto:dmarc@ourdomain. After a few weeks of reports "
            "look normal, change p=none to p=quarantine.\" Starting with p=none lets you see reports before "
            "anything is blocked.",
            EMAIL,
        ),
        _c(
            "CASTALIA-DMARC-002",
            "fail",
            Severity.MEDIUM,
            "DMARC is only watching, not asking inboxes to act",
            "p=none means \"send me reports, and still deliver the mail.\" That is a sensible first week. "
            "It does not stop fake mail. p=quarantine asks inboxes to treat failures as spam. "
            "p=reject asks them to refuse the message.",
            "After you have read a few weeks of reports and your real mail is passing, ask your email host to "
            "change p=none to p=quarantine. Send them this: \"Please move our DMARC policy from p=none to "
            "p=quarantine.\"",
            EMAIL,
        ),
        _c(
            "CASTALIA-DMARC-003",
            "fail",
            Severity.LOW,
            "DMARC does not send you reports",
            "An rua address is where inbox providers mail a summary of messages that failed checks. "
            "Without it, you cannot see who is sending mail as you.",
            "Ask your email host to add an rua address you can read. Send them this: \"Please add "
            "rua=mailto:dmarc@ourdomain to our DMARC record.\"",
            EMAIL,
        ),
        _c(
            "CASTALIA-DMARC-004",
            "fail",
            Severity.LOW,
            "DMARC applies to only some of your mail",
            "pct is the percentage of messages the policy covers. A number under 100 means some fake mail "
            "is still treated as if you had no policy.",
            "When you are ready for the policy to cover every message, ask your email host to set pct=100 "
            "or to remove pct. The default is 100.",
            EMAIL,
        ),
        _c(
            "CASTALIA-DMARC-005",
            "fail",
            Severity.HIGH,
            "More than one DMARC record is published",
            "Receivers expect one DMARC record. When they see two, they often ignore both, so you are back "
            "to having no policy.",
            "Ask your DNS host to delete the extra TXT record on _dmarc and leave a single v=DMARC1 record. "
            "Send them this: \"Please leave only one DMARC record.\"",
            DNS,
        ),
        _c(
            "CASTALIA-DMARC-OK",
            "pass",
            Severity.INFO,
            "DMARC asks inboxes to act on fake mail",
            "A single DMARC record is published with a policy of quarantine or reject, a report address, "
            "and coverage of all mail.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-DKIM-001",
            "fail",
            Severity.HIGH,
            "A DKIM selector you named has no published key",
            "DKIM lets receivers check that a message was signed by a key you published. "
            "Castalia looked up only the selector you typed. Nothing was published at that name, "
            "so mail signed with it cannot be checked.",
            "Copy the selector name from your email host's DKIM page and confirm the TXT record is saved. "
            "Send them this: \"The DKIM selector I was given does not resolve. Please republish the TXT record.\" "
            "Castalia does not try other names.",
            EMAIL,
        ),
        _c(
            "CASTALIA-DKIM-002",
            "fail",
            Severity.HIGH,
            "A DKIM selector you named is revoked",
            "A DKIM record with an empty p= value means the key was withdrawn. Receivers should fail mail "
            "that still claims to use it.",
            "Ask your email host whether this selector was retired on purpose. If you still send with it, "
            "ask them to publish the current key. Send them this: \"This DKIM selector has an empty p= value. "
            "Please publish the active key or tell me the selector we should use.\"",
            EMAIL,
        ),
        _c(
            "CASTALIA-DKIM-003",
            "info",
            Severity.INFO,
            "DKIM was not checked",
            "DKIM keys live at a name you choose, called a selector. Guessing selectors would mean probing "
            "for names, so Castalia only looks up selectors you pass with --dkim-selector.",
            "Run Castalia again with the selector from your email host. Google Workspace often uses google. "
            "Microsoft 365 often uses selector1 and selector2. Your host's DKIM page is the source of truth.",
            EMAIL,
        ),
        _c(
            "CASTALIA-DKIM-004",
            "fail",
            Severity.LOW,
            "A DKIM selector is still marked as testing",
            "t=y tells receivers the signature is in test mode, so some of them will not enforce it.",
            "When mail is signing correctly, ask your email host to remove t=y from that DKIM record.",
            EMAIL,
        ),
        _c(
            "CASTALIA-DKIM-OK",
            "pass",
            Severity.INFO,
            "DKIM selector is published",
            "A key is published for the selector you named, and it is not marked as testing or revoked.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-CAA-001",
            "fail",
            Severity.LOW,
            "No CAA record says which company may issue your certificate",
            "CAA is a short DNS note naming the certificate authorities allowed to mint a certificate for your "
            "domain. Without it, any authority your host can reach is allowed to try.",
            "Ask the person who buys your certificate which authority they use, then ask your DNS host to publish "
            "a CAA record for that name only. Let's Encrypt, for example, is letsencrypt.org. "
            "Send them this: \"Please add a CAA issue record for the certificate authority we actually use.\"",
            DNS,
        ),
        _c(
            "CASTALIA-CAA-OK",
            "pass",
            Severity.INFO,
            "CAA names who may issue certificates",
            "A CAA record is published. Castalia lists the tags it saw. It does not judge whether the named "
            "authority is the one you wanted.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-DNSSEC-001",
            "fail",
            Severity.LOW,
            "DNSSEC is not published for this domain",
            "DNSSEC lets resolvers check that your DNS answers were not altered on the way. Many small-business "
            "hosts still do not sign zones. Turning it on is worth doing when your DNS host supports it cleanly. "
            "A broken setup is worse than none, so this stays a low item.",
            "Ask your DNS host whether they can sign the zone and publish a DS record at the registrar. "
            "Send them this: \"Please enable DNSSEC and give me the DS record to add at the registrar.\"",
            DNS,
        ),
        _c(
            "CASTALIA-DNSSEC-002",
            "fail",
            Severity.MEDIUM,
            "DNSSEC keys are published, and the parent has no DS record",
            "The domain publishes DNSKEY records, but no DS record was found. Resolvers that check DNSSEC will "
            "treat the domain as unsigned until the registrar holds the matching DS record.",
            "Ask your DNS host for the DS record and give it to the company you bought the domain from. "
            "Send the registrar this: \"Please add the DS record my DNS host provided so DNSSEC validates.\"",
            REGISTRAR,
        ),
        _c(
            "CASTALIA-DNSSEC-003",
            "fail",
            Severity.HIGH,
            "A DS record is published, and the domain has no DNSKEY",
            "The parent says this domain is signed, but no DNSKEY was found. Resolvers that check DNSSEC can "
            "then fail closed and treat the domain as unreachable.",
            "Contact your DNS host and your registrar the same day. Send them this: \"A DS record is published "
            "but the zone has no DNSKEY. Please restore the keys or remove the DS record.\" "
            "Leaving a stale DS record in place can take the site and mail offline for some people.",
            DNS,
        ),
        _c(
            "CASTALIA-DNSSEC-004",
            "fail",
            Severity.MEDIUM,
            "DNSSEC records are published, and the SOA answer had no signature",
            "DS and DNSKEY were both found, but the SOA answer did not include an RRSIG. A validating resolver "
            "may reject the name. Castalia does not complete a full cryptographic check in this version.",
            "Ask your DNS host to confirm the zone is signing answers. Send them this: \"DS and DNSKEY exist, "
            "but the SOA response had no RRSIG. Please check the signatures.\"",
            DNS,
        ),
        _c(
            "CASTALIA-DNSSEC-005",
            "info",
            Severity.INFO,
            "DNSSEC records are published, and the signature check did not answer",
            "DS and DNSKEY were found. The extra lookup that looks for a signature did not answer, so this "
            "report does not claim the signatures are valid.",
            "Run Castalia again later, or ask your DNS host to confirm signatures are being served.",
            DNS,
        ),
        _c(
            "CASTALIA-DNSSEC-OK",
            "pass",
            Severity.INFO,
            "DNSSEC records are published and the SOA answer was signed",
            "A DS record, a DNSKEY, and an RRSIG on the SOA answer were all present. "
            "Castalia does not finish a full cryptographic validation in this version.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-TLS-001",
            "fail",
            Severity.CRITICAL,
            "The website did not complete a normal HTTPS connection",
            "Castalia tried to open https on port 443 the way a browser does. The connection did not succeed, "
            "so visitors may see an error, and the certificate and page headers could not be read.",
            "Ask your web host why https://yourdomain/ does not open. Send them this: \"A normal HTTPS "
            "connection to port 443 failed. Please restore the certificate and the site.\"",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-002",
            "fail",
            Severity.CRITICAL,
            "The certificate has expired",
            "Browsers warn people, or refuse the site, when the certificate's end date has passed. "
            "Customers will hesitate before they type a password or a card number.",
            "Ask your web host to renew the certificate and install the new one. Send them this: "
            "\"Our certificate expired. Please renew it and confirm the site opens without a warning.\" "
            "Many hosts renew automatically. Ask them to turn that on.",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-003",
            "fail",
            Severity.HIGH,
            "The certificate expires within 14 days",
            "There is still a padlock today. If nobody renews the certificate, browsers will start warning "
            "visitors when the date passes.",
            "Ask your web host to renew it this week and to confirm automatic renewal is on. "
            "Send them this: \"Our certificate expires within 14 days. Please renew it now.\"",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-004",
            "fail",
            Severity.MEDIUM,
            "The certificate expires within 30 days",
            "A month is enough time to renew, and short enough that it should be on someone's list.",
            "Ask your web host to renew the certificate and to turn on automatic renewal. "
            "Send them this: \"Our certificate expires within 30 days. Please renew it.\"",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-005",
            "fail",
            Severity.CRITICAL,
            "The certificate is for a different name",
            "The certificate the server presented does not list this domain. Browsers will warn visitors that "
            "the site may not be the one they asked for.",
            "Ask your web host to install a certificate that lists this exact domain, including www if that is "
            "the name you use. Send them this: \"The certificate served for this hostname does not match it. "
            "Please install a certificate that includes this name.\"",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-006",
            "fail",
            Severity.HIGH,
            "The certificate is not trusted by a normal browser",
            "The certificate is missing a public certificate authority, or it is self-signed. "
            "Visitors get a warning before they can continue.",
            "Ask your web host to replace it with a certificate from a public authority such as the one they "
            "already use for other sites. Send them this: \"Please install a publicly trusted certificate for "
            "this domain.\" Let's Encrypt is free if your host supports it.",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-007",
            "fail",
            Severity.HIGH,
            "The certificate uses a weak signature",
            "SHA-1 and MD5 signatures are obsolete. Browsers and some clients reject them or show warnings.",
            "Ask your web host to reissue the certificate with SHA-256 or stronger. "
            "Send them this: \"Please reissue our certificate. The current signature algorithm is too old.\"",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-008",
            "fail",
            Severity.HIGH,
            "The certificate is not valid yet",
            "The start date on the certificate is still in the future, so browsers will not accept it today.",
            "Ask your web host to install the current certificate. Send them this: \"The certificate's "
            "not-before date is in the future. Please install a certificate that is already valid.\"",
            WEB,
        ),
        _c(
            "CASTALIA-TLS-OK",
            "pass",
            Severity.INFO,
            "The certificate matches this domain and is currently valid",
            "A normal HTTPS handshake presented a trusted certificate for this name, with a modern signature, "
            "and the end date is more than 30 days away.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-HTTP-001",
            "fail",
            Severity.HIGH,
            "The homepage sends people to an unencrypted address",
            "Castalia requested https://yourdomain/ once. The reply redirects to http://, which means the next "
            "page is not protected. Castalia did not follow that redirect.",
            "Ask your web host to keep every redirect on https://. Send them this: \"The HTTPS homepage redirects "
            "to HTTP. Please redirect to HTTPS only, and turn on HSTS after that works.\"",
            WEB,
        ),
        _c(
            "CASTALIA-HTTP-002",
            "fail",
            Severity.MEDIUM,
            "The homepage did not return a normal success page",
            "The single request came back with an error status. Visitors may see an error, and the headers on "
            "an error page are an incomplete picture of the real site.",
            "Open the homepage in a browser. If you also see an error, ask your web host to restore it. "
            "Send them the status code from this report.",
            WEB,
        ),
        _c(
            "CASTALIA-HTTP-003",
            "info",
            Severity.INFO,
            "The homepage redirects to a different site, and Castalia stopped",
            "The reply points at another hostname. Castalia does not request that second site. "
            "Run it again on the destination if that name is also yours.",
            "If the destination is your real site, run Castalia on that domain too. "
            "If you did not expect a redirect, ask your web host where the homepage sends people.",
            WEB,
        ),
        _c(
            "CASTALIA-HTTP-004",
            "info",
            Severity.INFO,
            "The homepage redirects to another address on the same site",
            "Castalia read this reply and stopped. It does not request a second path. "
            "Headers below are from the redirect reply, which is sometimes thinner than the final page.",
            "If the destination is the page customers actually use, ask your host to send the same security "
            "headers on that page. You can also run Castalia on a hostname that serves the page directly.",
            WEB,
        ),
        _c(
            "CASTALIA-HTTP-OK",
            "pass",
            Severity.INFO,
            "The homepage answered over HTTPS",
            "One ordinary GET of / returned a success status and stayed on HTTPS.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-HDR-001",
            "fail",
            Severity.MEDIUM,
            "Browsers are not told to stay on HTTPS",
            "Strict-Transport-Security asks browsers to keep using HTTPS for this site, including the next visit. "
            "Without it, a person on a shared network can sometimes be steered back to an unencrypted copy.",
            "Ask your web host or the person who edits the site to send a Strict-Transport-Security header. "
            "Send them this: \"Please add Strict-Transport-Security: max-age=15552000; includeSubDomains "
            "on the HTTPS site, after you confirm HTTP redirects to HTTPS.\"",
            WEB,
        ),
        _c(
            "CASTALIA-HDR-002",
            "fail",
            Severity.MEDIUM,
            "HSTS is present and turned off",
            "max-age=0 tells browsers to forget the instruction to stay on HTTPS.",
            "Ask your web host to set a real lifetime. Send them this: \"Please set Strict-Transport-Security "
            "to max-age=15552000; includeSubDomains.\"",
            WEB,
        ),
        _c(
            "CASTALIA-HDR-003",
            "fail",
            Severity.MEDIUM,
            "The homepage can be framed by another site",
            "X-Frame-Options or a Content-Security-Policy frame-ancestors directive stops other sites from "
            "putting your page inside their own page. That trick is used to fool people into clicking something "
            "they did not mean to click.",
            "Ask whoever edits the site to add one of these headers. Send them this: \"Please add "
            "X-Frame-Options: SAMEORIGIN, or a Content-Security-Policy with frame-ancestors 'self'.\"",
            WEB,
        ),
        _c(
            "CASTALIA-HDR-004",
            "fail",
            Severity.LOW,
            "Browsers are not told to honor the declared file type",
            "X-Content-Type-Options: nosniff asks browsers not to guess that a file is a script or a page "
            "when the server said it was something else.",
            "Ask whoever edits the site to add the header. Send them this: \"Please add "
            "X-Content-Type-Options: nosniff.\"",
            WEB,
        ),
        _c(
            "CASTALIA-HDR-005",
            "fail",
            Severity.LOW,
            "No Content-Security-Policy is published",
            "Content-Security-Policy tells the browser which scripts and frames the page expected to load. "
            "It is a useful lock, and a mistaken policy can also break a page, so this stays a low item "
            "until someone can test it.",
            "Ask whoever edits the site to add a policy that matches how the site is built, including "
            "frame-ancestors. Send them this: \"Please add a Content-Security-Policy and test the homepage, "
            "the cart, and any embedded forms before it is enforced.\"",
            WEB,
        ),
        _c(
            "CASTALIA-HDR-006",
            "fail",
            Severity.LOW,
            "No Referrer-Policy is published",
            "Referrer-Policy controls how much of your address is sent when a visitor clicks onward to another "
            "site. A tight policy avoids leaking the full path of a private page.",
            "Ask whoever edits the site to add a policy. Send them this: \"Please add "
            "Referrer-Policy: strict-origin-when-cross-origin.\"",
            WEB,
        ),
        _c(
            "CASTALIA-HDR-007",
            "info",
            Severity.INFO,
            "The server names the software it runs",
            "A Server or X-Powered-By header tells the public which software answered. Hiding it is a small "
            "bit of tidiness. It is not a lock, and Castalia does not treat it as an emergency.",
            "If the header is easy to turn off, ask your host to remove the version number. "
            "Spend your time on the higher items first.",
            WEB,
        ),
        _c(
            "CASTALIA-HDR-HSTS-OK",
            "pass",
            Severity.INFO,
            "Browsers are told to stay on HTTPS",
            "Strict-Transport-Security is present and max-age is greater than zero.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-HDR-FRAME-OK",
            "pass",
            Severity.INFO,
            "Other sites are not invited to frame this page",
            "X-Frame-Options or frame-ancestors is set.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-HDR-XCTO-OK",
            "pass",
            Severity.INFO,
            "Browsers are told not to guess file types",
            "X-Content-Type-Options is nosniff.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-HDR-CSP-OK",
            "pass",
            Severity.INFO,
            "A Content-Security-Policy is published",
            "The homepage sends a Content-Security-Policy header. Castalia checks that it is present. "
            "It does not judge whether the policy is strict.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-HDR-REF-OK",
            "pass",
            Severity.INFO,
            "A Referrer-Policy is published",
            "The homepage tells browsers how much of the address to share when a visitor moves on.",
            "No action needed.",
        ),
        _c(
            "CASTALIA-RDAP-001",
            "fail",
            Severity.CRITICAL,
            "The domain registration has expired or is being deleted",
            "The public registration record says this name is expired, or it is in redemption or pending delete. "
            "If the name lapses, the site and the email can stop, and someone else can register it.",
            "Renew the domain today with the company you bought it from. Send them this: \"Please renew this "
            "domain immediately and turn on auto-renew.\" If the record says pending delete, ask them whether "
            "it can still be restored.",
            REGISTRAR,
        ),
        _c(
            "CASTALIA-RDAP-002",
            "fail",
            Severity.HIGH,
            "The domain name expires within 14 days",
            "When a domain expires, the website and email stop working. Fourteen days is a short window if a "
            "card on file has failed.",
            "Sign in at the company you bought the domain from and renew it, then turn on auto-renew. "
            "Send them this if you cannot find the button: \"Please renew this domain and confirm auto-renew is on.\"",
            REGISTRAR,
        ),
        _c(
            "CASTALIA-RDAP-003",
            "fail",
            Severity.MEDIUM,
            "The domain name expires within 30 days",
            "A month is enough time to renew, and short enough that the renewal should not wait for a quiet week.",
            "Renew the domain with the company you bought it from, and turn on auto-renew so the next year "
            "does not depend on a calendar reminder.",
            REGISTRAR,
        ),
        _c(
            "CASTALIA-RDAP-004",
            "fail",
            Severity.LOW,
            "The domain name expires within 60 days",
            "Two months is a comfortable time to renew. It is still worth doing before a trip or a busy season.",
            "Renew the domain, or confirm auto-renew is on and the card on file is valid.",
            REGISTRAR,
        ),
        _c(
            "CASTALIA-RDAP-005",
            "info",
            Severity.INFO,
            "No expiration date was in the public registration record",
            "Some country-code registries and some privacy setups do not publish an expiration date through RDAP. "
            "Castalia did not invent one.",
            "Sign in at the company you bought the domain from and read the expiration date there. "
            "Turn on auto-renew if it is off.",
            REGISTRAR,
        ),
        _c(
            "CASTALIA-RDAP-OK",
            "pass",
            Severity.INFO,
            "The domain name is registered for more than 60 days",
            "The public registration record includes an expiration date that is still more than 60 days away, "
            "and the status is not redemption or pending delete.",
            "No action needed. Auto-renew at your registrar is still worth confirming.",
        ),
    ]
}
