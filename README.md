# CertTailor

CertTailor is a policy module and graphical rule editor for Microsoft Active Directory Certificate Services (AD CS). It lets an enterprise certification authority (CA) customize certificates based on who enrolls.

For example, employees and contractors can request the same template. Employees keep the template's one-year lifetime. Contractor certificates expire after 30 days or when the account expires, whichever comes first. Both groups use their usual enrollment tools.

**[Download the latest release](https://github.com/NoMoreFood/CertTailor/releases/latest)** · [Administration guide](Docs/Administration-Guide.md) · [PDF guide](Docs/Administration-Guide.pdf) · [Try the lab example](Docs/Administration-Guide.md#run-the-engineering-example)

## What you can do with rules

In **CertTailor Rule Editor**, choose when a rule applies and what it changes. [Assign it to one or more templates](Docs/Administration-Guide.md#assign-rules-to-a-template) and set the order for each. Certificate edits require an enabled Active Directory (AD) user, [computer or managed service account](Docs/Administration-Guide.md#use-computer-and-service-accounts).

| Goal | Example |
| --- | --- |
| [Target specific requests](Docs/Administration-Guide.md#choose-what-to-match) | Match engineers in a pilot group, including nested members. Combine account, group, template and request criteria with **All Conditions** or **Any Condition**. |
| [Verify identity](Docs/Administration-Guide.md#check-enrollee-identity) | Require the email address in the request to identify exactly one AD account and match the CA-approved enrollee. |
| [Select another template](Docs/Administration-Guide.md#select-a-different-template) | Route accounts with `employeeType=Contractor` to a template with its own enrollment permissions and approval requirements. |
| [Set subject fields](Docs/Administration-Guide.md#change-subject-fields) | Fill the organizational unit from `department`, set a fixed organization name or extract part of a job title with a regular expression. |
| [Edit subject alternative names](Docs/Administration-Guide.md#edit-alternative-names) | Add an email address or user principal name while keeping existing DNS names. You can also remove individual entries or replace the full list, including IP addresses and URIs. |
| [Limit validity](Docs/Administration-Guide.md#set-certificate-validity) | Combine a lifetime cap in days with an expiration date from `accountExpires`. The earliest expiration wins. |
| [Control usages and policies](Docs/Administration-Guide.md#modify-usages-and-policies) | Add the email protection extended key usage (EKU), change key usage flags or remove a specific application or issuance policy. |
| [Manage extensions](Docs/Administration-Guide.md#set-custom-extensions) | Store an employee ID under your organization's object identifier (OID). Choose the encoding and criticality or remove an extension by OID. |

CertTailor starts with the requested template. If routing rules match, the last enforced match selects the template. Windows Default policy checks its permissions and issuance requirements. After approval, CertTailor applies the edits assigned to that template before AD CS signs the certificate. An enforced rule failure can deny issuance.

## One template, three outcomes

On a Windows Server lab CA, two [Engineering rules](Docs/Administration-Guide.md#run-the-engineering-example) applied to the **User** template. One set the department and organization in the subject. The other capped validity at 90 days and required an employee ID.

| Enrollee | CA result |
| --- | --- |
| Maya, Engineering | Issued a [90-day certificate](Docs/Examples/Engineering.cer) with `OU=Engineering`, `O=Example Company` and employee ID `E1042`. |
| Evan, Operations | Neither rule matched. His certificate retained the 365-day lifetime and had no employee ID extension. |
| Lena, Engineering | The CA [denied the request](Docs/Administration-Guide.md#trace-a-denial-and-retry) because her employee ID was missing. Her next request succeeded after the directory record was corrected. |

![Rule Editor preview showing Maya Chen's subject fields, employee ID extension and 90-day limit](Docs/Images/engineering-preview.png)

## Test and monitor rules in the editor

- **[Preview a request](Docs/Administration-Guide.md#preview-a-request)** on a domain workstation using a real AD account and sample request properties. Inspect **Rule Matches** and the resulting certificate values before saving changes.
- **[Find conflicts](Docs/Administration-Guide.md#review-rule-conflicts)** when rules overwrite the same field, select competing templates or leave no valid date range. Preview shows which conflicts affect the selected account.
- **[Test one rule](Docs/Administration-Guide.md#test-one-rule)** by checking **Audit Only** in **New Rule** or **Edit Rule**. For example, a trial 30-day limit appears in **Audit Proposals** while **Certificate Values** shows the enforced 90-day cap. The setting applies to every template using that rule. **Policy > Audit Only** suspends enforcement for the entire policy.
- **[Trace a request](Docs/Administration-Guide.md#follow-a-request-in-the-logs)** in **Events** on the issuing CA. Filter by request ID, time, source or level to diagnose a denial, review an audit proposal or check an exit action.

## Automate with PowerShell

**[Policy scripts](Docs/Administration-Guide.md#run-a-policy-script)** calculate certificate values from account, template and request data. Enforced scripts run as you during preview and as the CA service during issuance. A script error or timeout can deny enrollment. Audited rules skip their scripts.

**[Exit actions](Docs/Administration-Guide.md#handle-certificate-events)** can update an inventory after issuance or notify a service after revocation. The optional **Exit Module** also supports pending, denied, retrieved and imported events. Preview lists **Planned Scripts** without running them. A scheduled task runs [queued scripts](Docs/Administration-Guide.md#monitor-the-action-queue) independently, so a failed notification cannot undo issuance.

## Get started on a test CA

> **The x64 MSI registers and activates CertTailor on an enterprise CA.** It replaces the active policy module and restarts Certificate Services if running. [Record the current settings](Docs/Administration-Guide.md#prepare-the-issuing-ca) and schedule the change. On a domain workstation, the MSI installs only the tools.

1. [Install the MSI](Docs/Administration-Guide.md#install-and-activate-the-policy). A fresh policy leaves certificates unchanged. For event automation, select [Exit Module](Docs/Administration-Guide.md#enable-exit-actions) on **Custom Setup**. Setup registers it and enables the scheduled task.
2. Open **CertTailor Rule Editor** as administrator from the Start menu. On the CA, the shortcut opens the live policy. Check **Events** for startup event `100`. Press **F1** for the installed guide.
3. In **Rule Library**, [build the Engineering example](Docs/Administration-Guide.md#run-the-engineering-example) with your own organization and OID. Mark each rule **Audit Only**, assign it to your pilot template on **Templates** and preview a matching and a nonmatching account.
4. [Save the live policy](Docs/Administration-Guide.md#save-changes-on-the-ca), restart Certificate Services and enroll a test account. Filter **Events** by request ID. Check [audit proposals and errors](Docs/Administration-Guide.md#audit-a-policy-on-the-ca) in events `113` and `114`.
5. Clear **Audit Only** on the rules you want to enforce, save and restart the service. Enroll again and [verify the signed certificate](Docs/Administration-Guide.md#verify-an-issued-certificate).

To inspect an installed certificate, open `certmgr.msc` for users or `certlm.msc` for computers and choose **Personal > Certificates**. If enrollment fails, give your administrator the CA name, template, request ID if available, time and error message.

[Troubleshoot enrollment](Docs/Administration-Guide.md#troubleshoot-enrollment) · [Update or roll back](Docs/Administration-Guide.md#update-or-roll-back)
