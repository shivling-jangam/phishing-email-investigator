"""Create SAFE, synthetic sample emails.
Only reserved '.example' domains, documentation IPs and a harmless text attachment are used,
so nothing here can harm your computer or point to a real website."""
import os
from email.message import EmailMessage

os.makedirs("samples", exist_ok=True)


def build(path, headers, text, html=None, attachment=None):
    m = EmailMessage()
    for k, v in headers:
        m[k] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    if attachment:
        name, data = attachment
        m.add_attachment(data, maintype="text", subtype="html", filename=name)
    with open(path, "wb") as f:
        f.write(m.as_bytes())
    print("wrote", path)


# 1) Credential-harvesting phish: spoofed bank, failed auth, look-alike + IP links
build(
    "samples/01_credential_phish.eml",
    [
        ("Return-Path", "<bounce@mailer-7731.bulkrelay.example>"),
        ("Received", "from mailer-7731.bulkrelay.example (unknown [203.0.113.45]) by mx.example.org (Postfix) with ESMTP id 4F2A1; Mon, 14 Dec 2026 02:14:12 +0000"),
        ("Received", "from localhost (unknown [10.5.5.12]) by mailer-7731.bulkrelay.example with ESMTP; Mon, 14 Dec 2026 02:14:09 +0000"),
        ("Authentication-Results", "mx.example.org; spf=fail smtp.mailfrom=mailer-7731.bulkrelay.example; dkim=none; dmarc=fail (p=none) header.from=contos0bank-secure.example"),
        ("Received-SPF", "fail (mx.example.org: domain of bounce@mailer-7731.bulkrelay.example does not designate 203.0.113.45 as permitted sender)"),
        ("From", '"Contoso Bank Security" <alerts@contos0bank-secure.example>'),
        ("Reply-To", "<helpdesk.recovery@mailbox-support.example>"),
        ("To", "customer@example.org"),
        ("Subject", "URGENT: Unusual sign-in detected - verify your account within 24 hours"),
        ("Date", "Mon, 14 Dec 2026 02:14:09 +0000"),
        ("Message-ID", "<a81f3c@mailer-7731.bulkrelay.example>"),
        ("X-Mailer", "PHPMailer 5.2.14"),
    ],
    "Dear Customer,\n\nWe detected an unusual sign-in to your Contoso Bank account from a new device. "
    "For your protection your account will be suspended within 24 hours unless you verify your identity immediately.\n\n"
    "Verify now: http://contos0bank-secure.example/verify/login.php?id=8841\n\n"
    "If you do not verify, access to your account will be permanently restricted.\n\nContoso Bank Security Team\n",
    html='<html><body><p>Dear Customer,</p><p>We detected an unusual sign-in to your Contoso Bank account. '
         'Your account will be <b>suspended within 24 hours</b> unless you verify your identity immediately.</p>'
         '<p><a href="http://contos0bank-secure.example/verify/login.php?id=8841">https://www.contosobank.example/secure/login</a></p>'
         '<p>Or <a href="http://198.51.100.23/contoso/update">Update your password</a> now.</p>'
         '<p>Contoso Bank Security Team</p></body></html>',
)

# 2) Fake overdue invoice: risky attachment with double extension, punycode link
build(
    "samples/02_invoice_attachment.eml",
    [
        ("Return-Path", "<billing@northwind-payroll.example>"),
        ("Received", "from smtp-out.northwind-payroll.example (smtp-out.northwind-payroll.example [198.51.100.77]) by mx.example.org (Postfix) with ESMTP id 9C1B7; Sun, 13 Dec 2026 21:40:31 +0000"),
        ("Received", "from [192.168.1.44] (unknown [192.168.1.44]) by smtp-out.northwind-payroll.example with ESMTPSA; Sun, 13 Dec 2026 21:40:25 +0000"),
        ("Authentication-Results", "mx.example.org; spf=softfail smtp.mailfrom=northwind-payroll.example; dkim=fail header.d=northwind-payroll.example; dmarc=fail (p=none) header.from=northwind-payroll.example"),
        ("From", '"Northwind Accounts" <accounts@northwind-payroll.example>'),
        ("Reply-To", "<billing.desk@quick-invoice-pay.example>"),
        ("To", "finance@example.org"),
        ("Subject", "Invoice 1187 overdue - payment required"),
        ("Date", "Sun, 13 Dec 2026 21:40:25 +0000"),
        ("Message-ID", "<7d92e1@smtp-out.northwind-payroll.example>"),
    ],
    "Hello,\n\nInvoice 1187 is now overdue. Payment is required immediately to avoid service interruption. "
    "Open the attached invoice and sign in to the portal to confirm payment:\n"
    "http://xn--payrll-7ya.example/portal\n\nRegards,\nNorthwind Accounts\n",
    attachment=("Invoice_2026-1187.pdf.html", b"<html><body>SAMPLE ONLY - harmless text, not malware.</body></html>"),
)

# 3) Legitimate newsletter: everything passes, links match the real domain
build(
    "samples/03_legit_newsletter.eml",
    [
        ("Return-Path", "<news@contosobank.example>"),
        ("Received", "from mail.contosobank.example (mail.contosobank.example [192.0.2.25]) by mx.example.org (Postfix) with ESMTPS id 1A2B3; Mon, 14 Dec 2026 08:00:04 +0000"),
        ("Received", "from app01.contosobank.example (app01.contosobank.example [10.20.0.5]) by mail.contosobank.example with ESMTP; Mon, 14 Dec 2026 08:00:01 +0000"),
        ("Authentication-Results", "mx.example.org; spf=pass smtp.mailfrom=contosobank.example; dkim=pass header.d=contosobank.example; dmarc=pass header.from=contosobank.example"),
        ("From", '"Contoso Bank Newsletter" <news@contosobank.example>'),
        ("To", "customer@example.org"),
        ("Subject", "Your December statement is ready"),
        ("Date", "Mon, 14 Dec 2026 08:00:01 +0000"),
        ("Message-ID", "<n-1214@mail.contosobank.example>"),
    ],
    "Hello,\n\nYour December statement is ready. View it any time in the Contoso Bank app or here: https://www.contosobank.example/statements\n\nThank you for banking with us.\n",
    html='<html><body><p>Hello,</p><p>Your December statement is ready.</p>'
         '<p><a href="https://www.contosobank.example/statements">View statement</a></p></body></html>',
)

# 4) Tricky one: authentication PASSES (compromised partner account) but the link is deceptive
build(
    "samples/04_compromised_partner.eml",
    [
        ("Return-Path", "<priya.nair@partnerfirm.example>"),
        ("Received", "from mail.partnerfirm.example (mail.partnerfirm.example [192.0.2.88]) by mx.example.org (Postfix) with ESMTPS id 5E6F7; Tue, 15 Dec 2026 09:30:12 +0000"),
        ("Authentication-Results", "mx.example.org; spf=pass smtp.mailfrom=partnerfirm.example; dkim=pass header.d=partnerfirm.example; dmarc=pass header.from=partnerfirm.example"),
        ("From", '"Priya Nair" <priya.nair@partnerfirm.example>'),
        ("To", "analyst@example.org"),
        ("Subject", "Shared: Q4 budget review"),
        ("Date", "Tue, 15 Dec 2026 09:30:00 +0000"),
        ("Message-ID", "<q4share-889@mail.partnerfirm.example>"),
    ],
    "Hi,\n\nPlease review the shared Q4 budget file and sign in to view it. Action required before the Friday meeting.\n\n"
    "https://docs-share-review.example/view?file=Q4\n\nThanks, Priya\n",
    html='<html><body><p>Hi,</p><p>Please review the shared Q4 budget file and sign in to view it. Action required before the Friday meeting.</p>'
         '<p><a href="https://docs-share-review.example/view?file=Q4">https://partnerfirm.example/docs/Q4.pdf</a></p><p>Thanks, Priya</p></body></html>',
)
