# CertTailor

CertTailor lets administrators of Microsoft Active Directory Certificate Services (AD CS) customize certificates for AD users, computers and managed service accounts. You can put a department in the subject, add an employee ID extension, shorten a certificate's lifetime or select a different template. An independent exit module can run PowerShell after events such as issuance or revocation.

**Administration guide** · [Read online](Docs/Administration-Guide.md) · [Open the PDF](Docs/Administration-Guide.pdf) · [Build a rule in the editor](Docs/Administration-Guide.md#run-the-engineering-example)

## What changes for users

Enroll through your usual Windows tools. Open `certmgr.msc` for user certificates or `certlm.msc` for computer certificates. Go to **Personal > Certificates**. If enrollment fails, give your administrator the CA name, template, request ID if available, time and error message.

Administrators create rules in **CertTailor Rule Editor** and assign them to certificate templates. Windows policy evaluates the requested or selected template. After approval, CertTailor applies the edits assigned to that template.

In a Windows Server lab, the same **User** template produced these results with the [engineering rules](Docs/Administration-Guide.md#run-the-engineering-example).

| Enrollee | Result |
| --- | --- |
| Maya, Engineering | Her new certificate was valid for 90 days instead of 365. The subject gained `OU=Engineering` and `O=Example Company`, and a new extension held her employee ID. |
| Evan, Operations | Neither rule matched. The CA issued a 365-day certificate without the new extension. |
| Lena, Engineering | Her required employee ID was missing. The CA denied the request. After the directory record was corrected, a new request succeeded. |

![CertTailor Rule Editor preview for Maya Chen on the lab CA](Docs/Images/engineering-preview.png)

## Try a policy on a test CA

**The x64 MSI registers and activates CertTailor on an enterprise CA.** It replaces the selected policy module and restarts Certificate Services if running. [Record the current settings](Docs/Administration-Guide.md#prepare-the-issuing-ca) and schedule the change. To preview rules first, install on a domain workstation. Only the tools are installed there.

1. Run the [MSI on the test CA](Docs/Administration-Guide.md#install-and-activate-the-policy). Setup preserves existing rules. A fresh policy has no assignments and uses Windows Default policy decisions.
2. Run **CertTailor Rule Editor** as administrator. The Start menu shortcut opens the live rules. Check **Events** for a recent policy startup event `100`. Press **F1** for the administration guide.
3. In **Rule Library**, [build the engineering example](Docs/Administration-Guide.md#run-the-engineering-example) or use **File > Open** to explore `Tools\Rules.example.xml`. Use your own organization, extension OID and pilot template. Check the assignments on **Templates**.
4. To [test one rule](Docs/Administration-Guide.md#test-one-rule), check **Audit Only** in **New Rule** or **Edit Rule**. Leave **Policy > Audit Only** off so existing rules keep enforcing. The rule setting applies to every template that uses it.
5. On **Preview**, search for a user, [computer or service account](Docs/Administration-Guide.md#use-computer-and-service-accounts). Compare **Certificate Values** with **Audit Proposals**. Review **Rule Matches** and any [conflict warnings](Docs/Administration-Guide.md#review-rule-conflicts).
6. [Save the live policy](Docs/Administration-Guide.md#save-changes-on-the-ca), restart Certificate Services and enroll a test account. In **Events**, filter by request ID. Check [proposals and errors](Docs/Administration-Guide.md#audit-a-policy-on-the-ca) in events `113` and `114`.
7. To enforce the rule, clear its **Audit Only** checkbox, save and restart the service. Enroll again and [verify the signed certificate](Docs/Administration-Guide.md#verify-an-issued-certificate).

> **Policy > Audit Only** suspends enforcement for the entire policy. Audited rules skip scripts and certificate changes. Enforced scripts run as you during preview, and enforced rule failures can deny enrollment. Exit actions remain independent.

## Operate the CA

- [Trace a request](Docs/Administration-Guide.md#follow-a-request-in-the-logs) on **Events** in the Rule Editor on the CA. Enter the **Request ID** and select a row for details. To [diagnose a denial](Docs/Administration-Guide.md#trace-a-denial-and-retry), set **Level** to **Error**.
- [Update or roll back](Docs/Administration-Guide.md#update-or-roll-back) covers upgrades, policy selection and removal.
- For [exit actions](Docs/Administration-Guide.md#enable-exit-actions), select **Exit Module** on the MSI's **Custom Setup** page. To add it later, choose **Programs and Features > CertTailor > Change**. Setup registers the module and enables the scheduled task. [Assign an exit rule](Docs/Administration-Guide.md#create-an-exit-rule) to start processing events.
