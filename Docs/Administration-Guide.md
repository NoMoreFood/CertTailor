# CertTailor Administration Guide

Use the Rule Editor to create a policy, assign it to a template and preview the result. Follow a real enrollment on a Microsoft enterprise CA from the first rule to the signed certificate.

## Contents

### Rule Editor and deployment

- [Plan the rollout](#plan-the-rollout)
- [Prepare the issuing CA](#prepare-the-issuing-ca)
- [Get to know the Rule Editor](#get-to-know-the-rule-editor)
- [Assign rules to a template](#assign-rules-to-a-template)
- [Preview a request](#preview-a-request)
- [Read the preview results](#read-the-preview-results)
- [Install and activate the policy](#install-and-activate-the-policy)

### Worked examples

- [Run the engineering example](#run-the-engineering-example)
- [Set the lifetime and employee ID](#set-the-lifetime-and-employee-id)
- [Enroll from a user account](#enroll-from-a-user-account)
- [Verify an issued certificate](#verify-an-issued-certificate)
- [Trace a denial and retry](#trace-a-denial-and-retry)
- [Test one rule](#test-one-rule)
- [Audit a policy on the CA](#audit-a-policy-on-the-ca)
- [Review rule conflicts](#review-rule-conflicts)
- [Use computer and service accounts](#use-computer-and-service-accounts)

### Policy settings

- [Build match criteria](#build-match-criteria)
- [Choose what to match](#choose-what-to-match)
- [Check enrollee identity](#check-enrollee-identity)
- [Select a different template](#select-a-different-template)
- [Change subject fields](#change-subject-fields)
- [Edit alternative names](#edit-alternative-names)
- [Set certificate validity](#set-certificate-validity)
- [Modify usages and policies](#modify-usages-and-policies)
- [Set custom extensions](#set-custom-extensions)

### PowerShell and exit actions

- [Run a policy script](#run-a-policy-script)
- [Supply script inputs and results](#supply-script-inputs-and-results)
- [Create an exit rule](#create-an-exit-rule)
- [Enable exit actions](#enable-exit-actions)
- [Handle certificate events](#handle-certificate-events)
- [Monitor the action queue](#monitor-the-action-queue)

### Operations and recovery

- [Follow a request in the logs](#follow-a-request-in-the-logs)
- [Troubleshoot enrollment](#troubleshoot-enrollment)
- [Save changes on the CA](#save-changes-on-the-ca)
- [Update or roll back](#update-or-roll-back)
- [Reference for operators](#reference-for-operators)

## Plan the rollout

**Start with one issuing certification authority (CA) and one user template.** Choose a certificate field that you can verify independently. For example, the engineering pilot in this guide writes the user's department into the subject and limits the certificate to 90 days.

### Choose the component

| Goal | Component | What changes |
| --- | --- | --- |
| Model a rule against Active Directory (AD) | Rule Editor | A saved configuration. Preview the effect before changing the CA. |
| Set certificate fields, narrow validity or select a template | Policy module | The CA's active policy module. Windows Default policy still makes the enrollment decision. |
| Notify another system after a certificate event | Exit module | Choose the optional [Exit Module](#enable-exit-actions) in setup. It uses a local queue and a scheduled task. |

### Follow a request with enforcement enabled

1. If the requested template has **Use Another Template** rules, CertTailor evaluates them first. The last matching enforced rule selects the template Windows will evaluate.
2. Windows policy applies its permissions, issuance requirements and disposition. A native denial or pending decision ends this attempt before certificate edits.
3. For an approved request, CertTailor evaluates the certificate rules assigned to the effective template. Without assignments, the certificate passes through unchanged.
4. CertTailor computes the changes, checks the validity window and writes them to the candidate certificate. An enforced rule can deny a request if evaluation or a write fails. AD CS signs the resulting certificate on successful issuance.
5. If configured, the exit module handles subscribed events separately. A failed notification cannot reverse an issuance decision.

> **Check the audience first.** Certificate edits require an enabled AD user, computer or managed service account, even for fixed values or when no condition matches. [Test one rule](#test-one-rule) while keeping existing rules enforced, or [audit the whole policy](#audit-a-policy-on-the-ca) on a test CA.

### Decide when to expand the pilot

Capture one baseline issuance. Repeat it with the rule active, then test a nonmatching user and a missing required value. Compare the signed certificates, check the CA database and try the certificate in the application that will consume it. Repeat on each issuing CA before broadening enrollment.

## Prepare the issuing CA

Use an enterprise certification authority (CA) running Active Directory Certificate Services (AD CS) on Windows Server. The tools require .NET Framework 4.7.2 or later and Windows PowerShell 5.1. Plan a maintenance window for Certificate Services. Use an account with local administrator and CA management rights for installation.

### Record the current configuration

1. On the issuing server open **Certification Authority** (`certsrv.msc`). Right-click the CA and choose **Properties**. Record its name, the selection and settings on **Policy Module**, and the modules on **Exit Module**. Note any approval requirements for pending requests.
2. Under **Certificate Templates**, confirm that the CA issues the pilot template. Choose **Manage** to inspect its internal name, enrollment permissions, subject source, key usages and lifetime. See Microsoft's [template management instructions](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/manage-certificate-templates).
3. Open **Services** (`services.msc`) and record the state of **Active Directory Certificate Services**. Retain the current kit, rules and approved scripts. Confirm your recovery procedure covers the CA database, private key and configuration. See Microsoft's [CA backup procedures](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/migrate-certification-authority).

> **Review the active policy before installing.** The MSI selects CertTailor on an enterprise CA. Only one policy can be active. CertTailor delegates to Windows Default. If another policy enforces additional controls, resolve how to preserve them before installing.

### Choose where to start

Check the kit against your approved distribution. For a signed kit, verify the publisher and signature. Install the x64 MSI on a domain workstation to design rules without changing the CA. Install on the [issuing CA](#install-and-activate-the-policy) during the change window. A running CA will restart.

### Control access to inputs

Limit write access to release files, rule files and exit scripts to trusted administrators. Policy scripts run with the CA service's rights. Review who can edit directory attributes used for identity, usages or template selection. Requesters can supply some request fields.

## Get to know the Rule Editor

Open **CertTailor Rule Editor** from the Start menu or run `CertTailor.Editor.exe` from the kit. On the CA, the shortcut opens the live policy. The MSI includes this guide under **Help > Administration Guide** (**F1**).

### Start with the right file

- **File > New Policy Rules** opens a blank policy. Each rule can choose a certificate template or change the certificate.
- **File > New Exit Rules** opens a separate configuration for events such as issuance and revocation. The action column becomes **PowerShell Action**.
- **File > Open** loads a saved configuration. To explore the examples, open `Rules.example.xml` or `ExitRules.example.xml` from the kit. Choose **File > Save As** to create your working copy.

![Rule Library with two Engineering rules, their criteria and the changes each rule makes](Images/rule-library.png)

### Use the editor tabs

1. **Rule Library** shows what each rule does. Choose **New Rule** or **Edit Rule**. **Assigned Templates** lists the places that share an existing rule. Renaming it updates its assignments.
2. **Templates** controls where the rule runs and in what order. A new rule has no effect until you assign it.
3. **Preview** applies the open configuration to a selected account and template. You can preview unsaved edits.
4. **Events** shows the local Application log for both modules and the editor. Open it on the issuing CA to [follow a request](#follow-a-request-in-the-logs).
5. **Conflicts** appears when assigned rules could interfere. [Review the affected rules](#review-rule-conflicts) before deploying.

> **Check the status bar.** Look for **Policy Rules** or **Exit Rules** and the file path. Use **Save As** before experimenting. An asterisk in the title means you have unsaved changes.

## Assign rules to a template

On **Templates**, the left list contains the templates configured in this file. Select one to see its **Assigned Rules in Execution Order** on the right. The example below applies two rules to the lab's **User** template.

![Templates tab showing both engineering rules assigned to User in execution order](Images/templates.png)

### Choose the audience

1. For a new assignment, choose **Add** under **Certificate Templates**. For the supplied example, select **User** and choose **Edit Template** to move its assignments to your pilot template. Adding another template leaves **User** assigned.
2. Choose **Browse Active Directory** and select a template, or enter its common name or object identifier (OID) in **Template Name or OID**. Use only one identifier for each template. Confirm the CA publishes it.
3. Leave **Target Account Lookup** at **CA-Approved Requester** unless you require an [additional identity check](#check-enrollee-identity). Choose **OK**.
4. Click **Choose Rules**, check the rules this template should use and select **OK**. Use **Move Up** and **Move Down** to set the order. Review every assignment before saving.

### Change one assignment safely

- **Unassign** removes the selected rule from this template. **Delete** under **Certificate Templates** removes all assignments for that template from this file. Neither operation changes the template in Active Directory.
- **Delete Rule** on **Rule Library** removes the rule everywhere in the open configuration. To change only one template, create a separate rule and change that template's selection.

Among enforced rules, a later write to the same subject field replaces the earlier one. Validity limits combine, and template selection occurs before Windows evaluates the request. [Preview the result](#preview-a-request) after reordering.

## Preview a request

> **Review scripts before running a preview.** Matching enforced scripts run as you and can change external data. Preview skips scripts in audited rules and lists exit scripts without running them.

1. On **Preview**, select **Template**. **Browse Templates** adds directory choices for testing without assigning rules. For exit rules, select an **Event**.
2. Enter a name, DNS host name, service principal name (SPN) or `DOMAIN\name` in **Find Account**. Choose **Search** and confirm the account under **AD Account**.
3. If **Request Properties** appears, enter sample values. Leave a field blank to simulate an absent value. These samples stay out of the saved configuration. Choose **Run Preview**.

![Maya Chen's preview with the department, organization, employee ID and 90-day limit from the two rules](Images/engineering-preview.png)

Check **Certificate Values** for enforced changes and **Audit Proposals** for [individual trials](#test-one-rule). A whole-policy audit shows **Proposed Values**. Double-click a value or press **Enter** to read it in full. Repeat with an excluded user. Dates are estimates. Check the signed certificate after enrollment.

## Read the preview results

**Rule Matches** separates the matching decision from the certificate changes. Choose a row and click **View Criteria**, double-click the row or press **Enter**. If a rule is missing, check the template assignment and the selected event. Routing can bring in another template's rules.

![Rule Matches showing the two Engineering rules and their criteria for Maya Chen](Images/preview.png)

**Matched** means the rule's criteria passed. If a required value is missing, the transformation can still fail. **No Match** leaves that rule's actions out. Review the status above the results for errors and the directory source.

### Check an exit notification

For exit rules, **Planned Scripts** replaces **Certificate Values**. The **Issued** event below selects one script for Maya. Choosing **Denied** and running again returns an empty list because this rule subscribes only to issuance and revocation.

![Exit preview showing the event, script and rule for Maya's certificate](Images/planned-scripts.png)

## Install and activate the policy

### Run the MSI during the change window

1. [Record the current policy](#prepare-the-issuing-ca). Close the editor. On the enterprise CA, run the x64 MSI as an administrator. On **Custom Setup**, select **CertTailor** to review the tools folder. Leave **Exit Module** off for a policy-only installation. Read the change notice and choose **Install**.
2. Setup validates the rules, registers `CertTailor.Policy` and selects it. If Certificate Services was running, setup restarts it and checks that the CA accepts requests. If it was stopped, start **Active Directory Certificate Services** in **Services** when ready.
3. Reopen **Certification Authority**. In the CA's **Properties > Policy Module**, confirm **CertTailor**. In **CertTailor Rule Editor** on the CA, open **Events** and set **Source** to **CertTailor**. Look for setup completion (`301`) and a fresh startup (`100`). Select a row to check the authority and time.

> **A new policy has no assigned rules.** The CA applies Windows Default policy decisions. Setup copies Windows Default settings on first registration and preserves existing CertTailor settings and rules on upgrades. You can [enable exit actions](#enable-exit-actions) during installation or later through **Change**.

### Know which files the CA uses

| Location under `C:\Program Files\CertTailor` | Contents |
| --- | --- |
| `Tools` | Default location for the editor, guide, examples and registration scripts. The MSI can install these elsewhere. |
| Product folder itself | Live `CertTailor.dll`, editor and `Rules.xml`. This location stays fixed even if you move the tools. |
| `Exit` | Optional exit module, editor, worker, `ExitRules.xml`, `Scripts` and `Queue`. |

### Apply your pilot

Run **CertTailor Rule Editor** as administrator. Confirm the live `Rules.xml` path in the status bar. [Build and preview a rule](#run-the-engineering-example). For a reviewed draft, choose **File > Open**, then **File > Save As** and select the live file. This replaces the complete policy. Back up existing rules first.

[Save and restart](#save-changes-on-the-ca), select **Events > Refresh** and verify a new event `100`. [Enroll a pilot user](#enroll-from-a-user-account) and check the signed result. If startup fails, [check the error](#troubleshoot-enrollment) before resuming enrollment.

## Run the engineering example

**Goal.** Give engineers a 90-day certificate with their department, organization and employee ID. Keep the normal lifetime for everyone else. Deny the request if an engineer has no ID.

### Meet the lab users

On a private Hyper-V network, **DC01** hosted Active Directory and DNS for `pki.example.test`. **CA01** ran the enterprise root CA `Example Issuing CA`. Both were fresh Windows Server 2022 Standard VMs. The fictional users requested the built-in **User** template under their own accounts.

| Enrollee | Account | Department | Employee ID at first test |
| --- | --- | --- | --- |
| Maya Chen | `EXAMPLE\mchen` | Engineering | E1042 |
| Evan Brooks | `EXAMPLE\ebrooks` | Operations | O2035 |
| Lena Ortiz | `EXAMPLE\lortiz` | Engineering | Missing |

### Create the subject rule

1. Open **File > New Policy Rules**. On **Rule Library**, choose **New Rule**. Enter `Engineering Subject` in **Rule Name**.
2. Under **Match Criteria**, select **Add**. Choose **Target Account Attribute**, enter `department`, choose **Equals** and enter `Engineering`. Choose **OK**.

![Add Match Criterion with Target Account Attribute, department, Equals and Engineering](Images/criterion.png)

3. Under **Transformations**, choose **Add**. Select **Set Subject Field**. Set **Subject Field** to **Organizational Unit**, **Value Source** to **Active Directory Attribute** and **AD Attribute** to `department`. Choose **OK**.
4. Add another **Set Subject Field**. Choose **Organization**, set **Value Source** to **Fixed Value** and enter `Example Company`. Choose **OK** to accept the transformation and again to save the rule in the library.

If you opened the supplied example instead, both rules already exist. Select **Engineering Subject** and **Edit Rule** to compare the values. Continue with the [second rule](#set-the-lifetime-and-employee-id).

## Set the lifetime and employee ID

Create a second rule in the same policy. Use **Rule Library > New Rule** and enter `Engineering Employee Certificate`. Under **Match Criteria**, add the same `department` **Equals** `Engineering` condition.

### Add the two transformations

1. Under **Transformations**, choose **Add** and select **Limit Validity in Days**. Enter `90` in **Maximum Days** and choose **OK**.
2. Choose **Add** again and select **Set Extension**. Set **Extension OID** to `1.3.6.1.4.1.32473.1.1` for the lab. Choose **UTF-8 String** and **Preserve Existing**. Use **Active Directory Attribute** and enter `employeeID`. Leave **Text Operation** at **Use Original Value**.

![Set Extension with the lab OID, UTF-8 String encoding and employeeID as the source](Images/extension.png)

3. Choose **OK** in both dialogs. On **Templates**, [assign both rules](#assign-rules-to-a-template) to **User** in the isolated lab. Put **Engineering Subject** first. Choose **File > Save As** and save `C:\PKI\Pilot\Rules.xml`.

### Test before deployment

[Preview](#preview-a-request) `mchen` and `ebrooks`. Maya should match both rules and show `E1042` and **At most 90 days**. Evan should match neither rule. A missing ID for an engineer should produce an error. On the test CA, [save the reviewed copy as the live policy and restart](#save-changes-on-the-ca). Then [enroll](#enroll-from-a-user-account) and compare the certificates.

> **Limit the audience.** Outside this lab, use a dedicated pilot template and an OID allocated to your organization. Anyone who receives a certificate can read the employee ID.

## Enroll from a user account

Sign in as an authorized test user. In `certmgr.msc`, right-click **Personal**, choose **All Tasks > Request New Certificate**, select the enrollment policy and pilot template, then choose **Enroll**. Open **Personal > Certificates** to inspect the result. Record any failure and request ID.

### Check the result

In **Certification Authority** on the issuing CA, find the entry under **Issued Certificates**, **Pending Requests** or **Failed Requests**. Use the request ID to [review matching events](#follow-a-request-in-the-logs). A pending request still requires approval. For a denial, [identify the cause](#trace-a-denial-and-retry) before trying again.

In **Personal > Certificates**, double-click the issued certificate. The **General** tab should indicate that the user has the corresponding private key. On **Details**, compare the issuer, subject, subject alternative names, key usages, validity and custom extensions with the preview. [Compare the lab certificates](#verify-an-issued-certificate).

### Optional command-line enrollment

For a repeatable lab test, use a new private folder and save this as `User.inf`. The User template built the issued identity from AD.

```ini
[Version]
Signature="$Windows NT$"

[NewRequest]
Subject = "CN=Lab Enrollment"
RequestType = PKCS10
ProviderName = "Microsoft Software Key Storage Provider"
KeyAlgorithm = RSA
KeyLength = 2048
HashAlgorithm = SHA256
Silent = TRUE
```

In a command prompt, substitute your CA and template. Stop on error. Record the request ID. For an issued response, inspect the certificate before accepting it under the same user and computer.

```bat
SET CA=CA01.pki.example.test\Example Issuing CA
certreq.exe -new -q -user User.inf User.req
certreq.exe -submit -q -config "%CA%" -attrib "CertificateTemplate:User" ^
    User.req User.cer
certutil.exe -dump User.cer
certreq.exe -accept -q -user User.cer
```

The command-line run as Maya Chen produced request **9**, a 90-day certificate with `E1042` and a matching private key. See Microsoft's [certreq command reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certreq_1) for retrieval and other enrollment workflows.

## Verify an issued certificate

**Maya Chen's certificate lifetime fell from 365 days to 90 days.** Both rules matched her Engineering record. Evan Brooks requested the same template. Neither rule matched his Operations record, so his certificate retained the baseline lifetime.

| Request | Requester and condition | CA result | Employee extension |
| --- | --- | --- | --- |
| 4 | Maya, Windows Default baseline | Issued, 365 days | Absent |
| 5 | Maya, Engineering | Issued, 90 days | E1042 |
| 6 | Evan, Operations | Issued, 365 days | Absent |
| 7 | Lena, Engineering, missing ID | Denied | No certificate |
| 8 | Lena, Engineering, ID restored | Issued, 90 days | E1057 |

### Verify issuance after saving in the editor

Requests 4 through 8 used the baseline and supplied example. We then recreated the rules in the editor and saved them on the CA. Request **10** for Maya and **11** for Evan reproduced the 90-day and 365-day results. In the project files, open the [public certificate for request 10](Examples/Engineering.cer) (`Docs\Examples\Engineering.cer`). Choose **Details** to inspect it without installing it. [Compare the thumbprint](#follow-a-request-in-the-logs) with event `210` on the lab CA.

| Evidence | Observed in the signed certificate |
| --- | --- |
| Issuer | `CN=Example Issuing CA, DC=pki, DC=example, DC=test` |
| Subject | `E=mchen@pki.example.test, CN=Maya Chen, CN=Users, OU=Engineering, O=Example Company, DC=pki, DC=example, DC=test` |
| Alternative names | Both the UPN and email address remained `mchen@pki.example.test`. |
| Validity in UTC | From `2026-12-13 19:32:21` to `2027-03-13 19:32:21` |
| Serial number | `1F0000000AE54E50F64CC745C800000000000A` |
| `1.3.6.1.4.1.32473.1.1` | `0C 05 45 31 30 34 32`. The UTF8String tag and five-byte length precede `E1042`. |

The SHA-256 digest of the DER file is shown below. Use it to confirm that you are inspecting the same file. The sample contains no private key.

```text
4CB0D33049B7604CE0A0E487CD6FBBC783BC75DDF2FEFD5656B141813C559498
```

The preview estimates dates from the time you run it. Use the start and end on the signed certificate to check the lifetime.

## Trace a denial and retry

Lena Ortiz matched the Engineering rule, but her AD record lacked `employeeID`. CertTailor denied request **7** with `0x80094011`. The CA assigned no serial number.

### Find the failing step

1. In **Certification Authority > Failed Requests**, find Lena's entry and record the request ID.
2. On the CA, open **CertTailor Rule Editor > Events**. Set **Request ID** to `7` and **Level** to **Error**.
3. Select event `1`. Drag the divider up to see **Event Details**.

![The Events tab on CA01 shows the denial for request 7 and identifies the missing employeeID](Images/denial.png)

`Step=PlanTransformations` locates the failure in **Engineering Employee Certificate**.

### Choose the right correction

- **Required ID.** Correct AD, wait for replication, preview again and resubmit. After Lena's ID was set to `E1057`, request **8** succeeded for 90 days without a CA restart.
- **Optional ID.** In **Rule Library**, move **Set Extension** into a [separate rule with two criteria](#build-match-criteria). Keep **Limit Validity in Days** in the original rule so it still applies to every engineer. Assign both rules, preview and save.

Adding **Is Present** to the existing second rule would skip **both** the extension and the lifetime limit when the ID is absent. Use a negative test to catch that change before deployment.

## Test one rule

Leave **Policy > Audit Only** off. In **Rule Library**, choose **New Rule** or **Edit Rule** and check **Audit Only**. This applies to all assigned templates. To test a replacement, create a separate rule so the original stays active.

![Shorter Lifetime rule with Audit Only checked for the User template](Images/audit-rule.png)

Choose **OK** and [assign the rule](#assign-rules-to-a-template). In **Preview**, run both rules for Maya. **Certificate Values** keeps the 90-day limit. **Audit Proposals** shows the 30-day trial separately.

![Preview for Maya Chen showing the 30-day limit proposed by Shorter Lifetime](Images/audit-proposals.png)

[Check the results on the CA](#audit-a-policy-on-the-ca) before enforcing the rule.

## Audit a policy on the CA

### Verify a single rule

1. [Save the live policy and restart Certificate Services](#save-changes-on-the-ca). In **Events**, check startup event `100`. For [individual trials](#test-one-rule), expect `AuditOnly=False`. `AuditRuleCount` counts distinct assigned rules marked **Audit Only**.
2. Enroll a pilot account. Filter **Events** by **Request ID**. Look for `AuditRule` and the rule name. Check `106` for matches, `113` for proposals or skipped scripts and `114` for audit errors. Each trial runs separately. A failure in one trial leaves other rules in effect.
3. Check the final decision and signed certificate. To enforce the rule, clear **Audit Only** in **Edit Rule**, save, restart and enroll again. An enforced rule failure can deny the request.

### Audit the whole policy

**Policy > Audit Only** suspends all policy enforcement. Use a test CA. The status bar shows **Policy Rules · Audit Only** and **Preview** shows **Proposed Values**. After saving and restarting, confirm `AuditOnly=True` in event `100`. Windows evaluates the original request. Clearing the menu check preserves individual rule settings.

![Audit proposals for the lab machine request with the original Windows disposition retained](Images/audit-log.png)

In the lab, request **16** retained 365 days despite the 90-day proposal. Event `103` recorded approval. Request **19** lacked an attribute. Event `114` recorded the error and Windows still approved it.

> **Audited rules skip scripts in preview and enrollment.** Exit actions still run. All rules must pass configuration checks.

## Review rule conflicts

The **Conflicts** tab appears when assigned actions could interfere. It lists up to 200 potential conflicts across templates. Each row names a template and the affected rules. Select a row and choose **Go to Template** to inspect the assignments.

![Conflicts on the Machine and User templates in a draft policy on CA01](Images/potential.png)

### Decide which change should take effect

- **Overwritten field.** On `Machine`, both rules set **Organizational Unit** (`Subject.OrgUnit`). The later value wins. Move the intended rule down or narrow its criteria. Use **Add** to preserve existing entries where the transformation offers it.
- **Competing templates.** On `User`, two selectors choose different destinations. The last match wins. Restrict the criteria if each account should have only one destination.
- **Empty validity window.** An earliest start on or after the latest expiration makes issuance impossible. Correct the dates or separate the conditions. Two maximum lifetimes simply use the shorter cap.

If the overlap is deliberate, keep the assignments in the intended order. For example, use the first rule for a default and let a more specific rule replace it for a pilot group.

### Confirm a match

Run **Preview** for the account. The **Conflicts** tab inside the results lists conflicts among actual matches, including resolved dates. Draft warnings include trials so you can check for conflicts before enforcement. Individual trials stay out of the enforced results. Script outputs can be checked only when scripts run. Warnings leave rule order unchanged. Look for event `115` on the CA in either mode. Logging is limited to 20 conflicts each for template selection and certificate changes per attempt.

## Use computer and service accounts

Match the requester recorded by the CA. A service can enroll as a domain user, a computer or a managed service account. The exit worker's **Service Account** setting only controls who runs queued actions.

### Try the Machine template

1. In **Rule Library**, create `Managed Hosts`. Choose **Add** under **Match Criteria**. Use **Target Account Attribute**, `objectClass`, **Equals**, `computer`. This also matches managed service accounts. Add **Nested Group Membership** with your pilot group's distinguished name and choose **All Conditions**.
2. Add **Set Subject Field**. Choose **Organizational Unit**, **Active Directory Attribute** and `dNSHostName`. Optionally [set a custom extension](#set-custom-extensions) from `sAMAccountName`. Assign the rule to `Machine` on the test CA.
3. In **Preview**, search by DNS name or account name, including the final `$`. In the lab, `CA01$` and `CTPolicyTest$` matched both a nested group and their primary group, Domain Computers.

![Proposed values for EXAMPLE\CTPolicyTest$ from the nested group and account attributes](Images/service-account.png)

In the lab, **Server Defaults** set a 90-day cap and an initial organizational unit. After enforcement, request **20** for `CA01$` received 90 days, `OU=CA01.pki.example.test` and the account name extension. Use `certlm.msc` to inspect an installed machine certificate.

**Check the template for service accounts.** Windows denied the group managed service account on `Machine` (request **21**). On a dedicated lab template with enrollment rights for that account and a request-supplied subject, request **23** received a one-day certificate with `OU=CTPolicyTest.pki.example.test` and `CTPolicyTest$` in the extension.

## Build match criteria

Choose **Rule Library > New Rule** or select a rule and choose **Edit Rule**. Under **Match Criteria**, choose **Add**. Each criterion checks one source. Repeat **Add** to combine checks. The match mode appears with the second condition.

### Make an employee ID optional

To keep a 90-day cap even when the ID is missing, leave the lifetime rule in place. Select its **Set Extension** entry under **Transformations** and choose **Remove**. Choose **OK**. Create a new rule named `Optional employee ID` and recreate just the [extension transformation](#set-the-lifetime-and-employee-id).

![Optional employee ID rule with All Conditions, department equals Engineering and employeeID is present](Images/optional-id.png)

Add two **Target Account Attribute** criteria. Set `department` to **Equals** `Engineering` and `employeeID` to **Is Present**. Select **All Conditions**. Assign this new rule to the pilot template. Preview an engineer with no ID. The lifetime cap should remain and the extension should disappear.

> **Check the match mode.** **Any Condition** allows either test to trigger the rule. That would include employees outside Engineering who have an ID. Without criteria, a rule runs for every eligible request in its assigned scope.

## Choose what to match

In **Match Criteria > Add**, select **Match Source** first. The remaining fields change to fit the source.

| Match source | What to enter |
| --- | --- |
| Target Account Attribute | Set **AD Attribute** to an LDAP display name such as `department`. Choose a suggestion or type the name of a schema attribute. |
| Certificate Template Attribute | Enter a **Template Attribute** such as `cn` or `displayName`. The value comes from the template's directory object. |
| Certificate Request Property | Select a **Request Property**, such as `Subject.CommonName`. Review who supplies the value before relying on it. |
| Nested Group Membership | Enter the full **Group Distinguished Name**, for example `CN=Pilot,OU=Groups,DC=pki,DC=example,DC=test`. The check includes nested membership, the primary group and its parents. |

### Choose a comparison

| Comparison | When it matches |
| --- | --- |
| Equals, Contains, Starts With, Ends With | At least one text value passes the test. Comparisons ignore case. |
| Does Not Equal | The property is present and no value equals the supplied text. |
| Is Present, Is Absent | Checks whether a value exists. This works for binary attributes too. No comparison text is needed. |

Missing values fail all text comparisons, including **Does Not Equal**. Use **Is Absent** to find missing data. A missing attribute used by a matched transformation can deny issuance. A group check needs only the group name.

### Test the input

In **Preview**, select the template and account. **Request Properties** appears when the rules need additional request data. Enter an example, run the preview and check **Rule Matches**. Then clear the field and repeat. The editor derives `RequesterName` from the selected account.

When switching **Event** in an exit preview or routing to another template, check for additional requested properties. The editor clears old results when the inputs change. Run the preview again to refresh them.

## Check enrollee identity

Open **Templates**, select a template and choose **Edit Template**. **Target Account Lookup** normally uses **CA-Approved Requester**. CertTailor resolves the enrollee approved by the CA, including a request made on someone else's behalf.

### Require a second match

Use **Match a Request Property** only if the incoming request reliably carries a unique value. For example, to compare an email address to the directory, set **Request Property** to `Subject.EMail` and **AD Lookup Attribute** to `mail`. Choose **OK**.

![Edit Template showing Match a Request Property, Subject.EMail and the mail lookup attribute](Images/lookup.png)

The property must supply one nonblank value identifying exactly one enabled account in the home domain. Its security identifier (SID) must match the CA-approved enrollee. A missing, ambiguous or conflicting value fails the check. For `RequesterName` paired with `sAMAccountName`, CertTailor removes the domain prefix.

The lookup belongs to the template. A rule condition cannot guard a missing lookup input. Preview a matching address, a blank field and another user's address before enabling this check.

### Search across the forest

Select **Directory > Use Global Catalog** for forest searches. This setting applies to the open configuration. Search for the account again after switching. Incomplete attributes, group checks and additional lookups can require access to a full domain replica. Check the server in the preview status and in Application event 105 on the CA.

## Select a different template

A **Use Another Template** transformation changes the template Windows evaluates. Configure it as the only transformation in its rule. The destination's own rules control any edits after approval.

1. On **Rule Library**, create `Route contractors`. In **Match Criteria**, add **Target Account Attribute**, `employeeType`, **Equals**, `Contractor`.
2. Under **Transformations**, choose **Add > Use Another Template**. Choose **Browse Active Directory** or fill in **Template Name or OID**. This example uses `ContractorUser`. Choose **OK** twice.

![Use Another Template with ContractorUser as the destination](Images/select-template.png)

3. Create a separate rule named `Limit contractor lifetime`. Leave **Match Criteria** empty. Add **Limit Validity in Days** and enter `30`.
4. On **Templates**, assign the routing rule to `PilotUser` and the lifetime rule to `ContractorUser`. Substitute templates that exist in your directory. Publish the destination and review its enrollment permissions.

### Check three paths

| Request | Expected result |
| --- | --- |
| Contractor requests `PilotUser` | Windows evaluates `ContractorUser`. After approval, the 30-day cap applies. |
| Other user requests `PilotUser` | No routing rule matches. Windows evaluates `PilotUser`. |
| Direct request for `ContractorUser` | Its lifetime rule still applies after approval. |

The last matching enforced selection rule wins. Selection runs once per verification attempt, so avoid chains. A pending request can be evaluated again on resubmission. Check **Certificate Values**, then event 111 and the template recorded by the CA.

For [computer and service accounts](#use-computer-and-service-accounts), use the same assignment process. An audited selector records its proposal in event `113`. Only enforced selectors can redirect a request. Certificate rules run for the template Windows approves. A whole-policy audit simulates the proposed route while Windows evaluates the original request.

## Change subject fields

On **Rule Library**, edit the rule. Under **Transformations**, choose **Add > Set Subject Field**. Pick the **Subject Field**, then choose **Value Source**. To change an existing entry, select it and choose **Edit**.

| Value source | Example |
| --- | --- |
| Active Directory Attribute | Set **Organizational Unit** from the user's `department`. |
| Fixed Value | Set **Organization** to `Example Company`. |
| Certificate Template Attribute | Read `displayName` from the template, for example to populate a title. |

### Use part of a text value

For **Title**, select **Active Directory Attribute** and enter `title`. Change **Text Operation** to **Regex Replace**. Enter `^Regional (.+)$` in **Regex Pattern** and `$1` in **Replacement**. Choose **OK**. Preview a user whose title is `Regional Manager` and verify the value is `Manager`.

![Set Subject Field with Title, the title attribute and a regular expression replacement](Images/text-replace.png)

A pattern that finds no match leaves the text intact. **Use Original Value** copies the entire string. Regular expressions have a 250 ms timeout and a 65,536-character result limit. A blank result can deny issuance.

### Check what the CA accepts

The CA's `SubjectTemplate` setting must permit the field. A later write to the same field replaces the earlier one. A multivalued source supplies multiple relative distinguished names. Every value must be nonblank. **Country** requires one two-letter code.

## Edit alternative names

Choose **Rule Library > Edit Rule**. Under **Transformations**, choose **Add**. Pick an operation for the subject alternative name (SAN) extension.

- **Add Subject Alternative Names** keeps existing names and adds distinct entries.
- **Remove Subject Alternative Names** removes matching entries. Use **Remove Extension** if you intend to remove the entire SAN.
- **Set Subject Alternative Names** replaces the whole list. Supply every name the certificate must retain.

### Add an email address and sign-in name

1. Choose **Add Subject Alternative Names**. Leave **Criticality** at **Preserve Existing**.
2. Under **Alternative Names**, choose **Add**. Set **Name Type** to **Email Address**, **Value Source** to **Active Directory Attribute** and **AD Attribute** to `mail`. Choose **OK**.
3. Add **User Principal Name** from `userPrincipalName`. Check both entries, then choose **OK** in the transformation and the rule.

![Alternative Names list containing an email address from mail and a user principal name from userPrincipalName](Images/alt-names.png)

Each source value becomes a name. Other choices are **DNS Name**, **IP Address** and **URI**. DNS matching ignores case. Use dotted-decimal IPv4, IPv6 without a scope or port, or an absolute URI.

Open the issued certificate's **Details** tab and check **Subject Alternative Name**. Verify that the client and relying service recognize the intended identity.

## Set certificate validity

Under **Transformations**, choose **Add** and select the limit you want. Add more than one when necessary. CertTailor applies the most restrictive start and end allowed by the template, the CA and every matching enforced rule.

### Cap the lifetime

For the engineering rule, choose **Limit Validity in Days** and enter `90` in **Maximum Days**. Use a positive whole number. The cap runs from the final start time. It never lengthens a shorter certificate.

![Limit Validity in Days with Maximum Days set to 90](Images/validity.png)

### Stop at the end of a contract

1. Create a rule with the criterion `employeeType` **Equals** `Contractor`. Choose **Transformations > Add > Limit Validity in Days**. Enter `30`.
2. Add **Set Latest Expiration**. Set **Value Source** to **Active Directory Attribute** and enter `accountExpires`. Choose **OK**. The AD values zero and the maximum signed 64-bit integer represent no additional expiration limit.
3. If the attribute can be missing, decide whether to deny the request or keep only the 30-day cap. For the latter, move **Set Latest Expiration** to a separate rule with both the contractor and `accountExpires` **Is Present** criteria. Use **All Conditions** and assign both rules.

### Choose a date boundary

**Set Earliest Start** can move the start later. **Set Latest Expiration** can move the end earlier. For **Fixed Value**, enter a UTC timestamp such as `2030-01-01T00:00:00Z` in **UTC Date or File Time**. The editor also accepts LDAP generalized time or a Windows file time.

> **Test the intersection.** If a contractor's account expires in 12 days, a 30-day cap still ends at account expiration. If the final end is no later than the start, issuance fails. Compare **Validity Limits** and estimated dates in **Preview** with the signed certificate.

## Modify usages and policies

Open **Rule Library > Edit Rule** and choose **Add** under **Transformations**. Check how the application uses the certificate before changing any usage or policy.

### Change key usage

Choose **Change Key Usage**. For **Operation**, choose **Add** or **Remove** to change selected flags. **Set** replaces all flags. Check the intended **Usage Flags** and review **Criticality**. This example adds **Digital Signature** and retains other uses.

![Change Key Usage with Add, Digital Signature and Preserve Existing](Images/key-usage.png)

At least one flag must remain. **Encipher Only** and **Decipher Only** require **Key Agreement**. **Certificate Signing** requires CA basic constraints. **Content Commitment** is the nonrepudiation flag.

### Edit an extended key usage or policy

| Transformation | Fields and effect |
| --- | --- |
| Add Extended Key Usage, Remove Extended Key Usage | Enter one **EKU OID**. For example, `1.3.6.1.5.5.7.3.4` represents email protection. |
| Change Policy OID | Choose **Windows Application Policies** or **Issuance Policies**, set **Operation** to **Add** or **Remove** and enter the **Policy OID**. Other entries keep their qualifiers. |

Adding an existing entry or removing an absent one leaves membership unchanged. Removing the last entry requires an explicit **Remove Extension**. Confirm how absence affects the consuming application.

## Set custom extensions

Use **Set Extension** when the receiving application expects a specific object identifier and encoding. Use the dedicated transformations for [alternative names](#edit-alternative-names) and [usages and policies](#modify-usages-and-policies). **Set Extension** supplies the complete replacement value.

### Choose an encoding

On **Rule Library**, edit the rule. Choose **Transformations > Add > Set Extension**. Enter the **Extension OID**, then set **Encoding**.

| Encoding | Value to supply |
| --- | --- |
| UTF-8 String | One text value. In the [engineering example](#set-the-lifetime-and-employee-id), `employeeID` is encoded as a UTF8String. |
| IA5 String (ASCII) | Text consisting only of ASCII characters. |
| Octet String | Bytes to wrap in an OCTET STRING. For **Fixed Value**, enter Base64 in **Base64 Value**. |
| Raw DER | One complete, definite-length inner DER value. Use Base64 for a fixed value or select a binary directory attribute. |

Under **Value Source**, choose **Active Directory Attribute**, **Fixed Value** or **Certificate Template Attribute**. Text encodings also offer **Text Operation**. Supply one value. A missing required input or an invalid encoding can deny the request.

### Review criticality

- **Preserve Existing** keeps the existing setting. A new extension defaults to noncritical.
- **Critical** requires relying applications to understand the extension. Test each client that uses the certificate.
- **Noncritical** explicitly clears the critical flag.

### Remove a whole extension

Choose **Remove Extension** and enter **Extension OID**. Both raw operations limit OIDs to 31 characters. The CA controls template identifiers, the AD SID binding and basic constraints. CertTailor rejects direct edits to those protected OIDs.

> **Verify the signed data.** Preview a user with one value and one with no value. After enrollment, compare the OID, criticality and bytes on the issued certificate with the application's requirements. [Inspect the lab certificate](#verify-an-issued-certificate) for a worked example.

## Run a policy script

Use a built-in transformation when it covers the change. For custom logic, choose **Run PowerShell Script**. Matching enforced scripts run as the CA service during issuance and as you in **Preview**. A rule marked **Audit Only** skips its scripts in both places. **Policy > Audit Only** skips all policy scripts.

### Configure a script transformation

1. In **Rule Library**, create `Contractor script`. Under **Match Criteria**, add **Target Account Attribute**, `employeeType`, **Is Present**.
2. Under **Transformations**, choose **Add > Run PowerShell Script**. Replace the sample in **Script** with the following. This example caps contractor certificates at 30 days. Other users receive no change.

```powershell
param($Request)
if ($Request.User.employeeType[0].Text -eq 'Contractor') {
    @{ MaxValidityDays = 30 }
}
```

3. Enter `employeeType` in **Account Attributes** and `10` in **Timeout (Seconds)**. Leave the other two input lists blank. Choose **OK** in both dialogs.

![Run PowerShell Script showing the contractor script, declared account attribute and timeout](Images/script-dialog.png)

Assign the rule to a pilot template. Preview a contractor and another employee. Check **Validity Limits**. Keep external side effects out of policy scripts. For notifications, [create an exit rule](#create-an-exit-rule).

## Supply script inputs and results

The **Run PowerShell Script** dialog lets you specify which values the script receives. Separate names with spaces. Leave unused lists blank. A script can return one hashtable or no result.

### Declare the inputs

| Editor field | Where the script reads it |
| --- | --- |
| Request Properties | `$Request.Properties` contains the named request fields as text. Use `RequesterName` or `Subject.CommonName`, for example. Missing values are null. |
| Account Attributes | `$Request.User` holds the declared attributes for users, computers and managed service accounts. For `employeeID`, read the first text value as `$Request.User.employeeID[0].Text`. |
| Template Attributes | `$Request.Template` holds attributes of the certificate template. For `displayName`, use `$Request.Template.displayName[0].Text`. |
| Timeout (Seconds) | Default 30. The host stops the script if the deadline expires. |

Account and template attributes are arrays of objects with `Text` and `Base64`. Use `Base64` for binary data. `$Request.Rule` identifies the current rule. `$Request.MatchedGroups` lists the distinguished names matched by nested group checks.

### Return the changes

- `Subject` maps field names to one or more values. For example, `@{ Subject = @{ OrgUnit = 'Engineering' } }` sets **Organizational Unit**. Use the [field names for scripts](#reference-for-operators) inside the hashtable.
- `SubjectAlternativeName` replaces the full SAN. Map `Email`, `Upn`, `Dns`, `Ip` or `Uri` to one or more values.
- `Extensions` supplies one or more tables with `Oid`, `Encoding`, `Value` and optional `Critical`. The encoding names in a script are `utf8`, `ia5`, `octets` and `der`. `RemoveExtensions` supplies OIDs to remove.
- `NotBefore` and `NotAfter` supply dates. `MaxValidityDays` sets a positive day limit. The normal validity intersection applies.

> **Keep the pipeline clean.** Suppress incidental output. More than one result, an unsupported key, invalid data, a script error or a timeout can deny issuance. The JSON reply limit is 1 MiB. The host closes child processes when the action ends. Test the script in an isolated environment first.

## Create an exit rule

The optional [Exit Module](#enable-exit-actions) runs scripts after certificate events. This example records issuance and revocation in the Application log. You can create and preview rules before installing the feature.

### Choose a script and events

1. Choose **File > New Exit Rules**. Verify **Exit Rules** in the status bar. On **Rule Library**, choose **New Rule** and enter `Record User Certificate`.
2. In **Script File**, enter `Write-CertificateEvent.ps1`. Use the file name only. Leave **Timeout (Seconds)** at `120`. Check **Issued** and **Revoked** under **Events**.
3. In **Match Criteria**, choose **Add**. Set **Match Source** to **Certificate Request Property**, **Request Property** to `RequesterName` and **Comparison** to **Is Present**. Choose **OK** in both dialogs.

![Exit rule showing the event logger, Issued and Revoked checkboxes and the requester criterion](Images/exit-rule.png)

### Assign and test

On **Templates**, [assign the rule](#assign-rules-to-a-template) to the lab's **User** template. Select **Preview** and choose **Issued** as the **Event**. Find Maya, then choose **Run Preview**. **Planned Scripts** should list `Write-CertificateEvent.ps1`. Switch to **Denied** and run again. The list should be empty. Preview never launches an exit script.

Save the draft with **File > Save As** before closing the editor. The kit also includes `ExitRules.example.xml` with this rule. [Enable exit actions](#enable-exit-actions) on the CA before deploying the draft.

## Enable exit actions

### Select the optional MSI feature

1. On the enterprise CA, close the editor and plan a service restart. In the MSI, choose **Next** to open **Custom Setup**. For an existing installation, open **Programs and Features**, select **CertTailor > Change**, then choose **Change** in the wizard.
2. Click the icon beside **Exit Module** and choose **Will be installed on local hard drive**. Choose **Next** and confirm. Setup registers the exit alongside the CA's other exits and enables **CertTailor Exit Actions** in Task Scheduler. A running CA restarts. A stopped CA stays stopped.
3. Open **CertTailor Rule Editor > Events** on the CA. Set **Source** to **CertTailorExit**. Look for setup completion (`301`) and module startup (`220`). On a fresh installation, `EventMask=0` means the module has no subscriptions yet.

> **Review existing jobs before enabling the feature.** Setup preserves existing exit rules, scripts and queued work. Selecting the feature places an existing CertTailor exit under MSI management. When the dispatcher starts, it can resume pending jobs.

### Configure the action and account

Run the editor as administrator. Open the [reviewed draft](#create-an-exit-rule) or the live `C:\Program Files\CertTailor\Exit\ExitRules.xml`. Setup supplies `Write-CertificateEvent.ps1` in `Exit\Scripts`. Use File Explorer to put reviewed custom scripts in that folder.

1. Open **Directory > Script Settings**. For the example, enter `displayName mail` in **Account Attributes** and `cn displayName` in **Template Attributes**.
2. Leave **Service Account** blank for Local Service. For domain access, specify a provisioned managed service account such as `EXAMPLE\CertActions$`. Allow the CA to retrieve its password.

![Script Settings for exit actions with account and template attributes and the default Local Service identity](Images/script-settings.png)

3. Choose **OK** and [save the live exit rules](#save-changes-on-the-ca). For a draft, use **File > Save As** to replace the live file after backing it up. Restart Certificate Services. For the example, confirm event `220` lists **Issued** and **Revoked**. [Trace a pilot request](#follow-a-request-in-the-logs) to events `210` and `231`.

## Handle certificate events

In **Rule Library > Edit Rule**, check one or more **Events**. The module uses the certificate's template when available, then the request's template attribute. Test each subscription in **Preview > Event**.

| Event | What to expect |
| --- | --- |
| `Issued` | A certificate was issued. Use its serial number or thumbprint for downstream correlation. |
| `Pending`, `Denied` | An unresolved or unsuccessful request. `Certificate` is null. |
| `Revoked` | The event can include a certificate and a `Revocation` object with reason and UTC times. |
| `Retrieved`, `Imported` | A retrieval or import. Treat each as its own event. Check which request details are available. |

### Write an action

Start the file with `param($EventData)`. The example below writes a minimal Application log entry for an issued certificate using the registered event source. Configure this script only for `Issued`.

```powershell
param($EventData)
$ErrorActionPreference = 'Stop'
if (-not $EventData.Certificate) { throw 'Missing certificate.' }
$message = "Issued certificate.`nRequestId=$($EventData.Request.Id)"
$message += "`nActionId=$($EventData.ActionId)"
Write-EventLog -LogName Application -Source CertTailorExit -EventId 210 `
    -EntryType Information -Message $message
```

### Read the event snapshot

- `Event`, `OccurredUtc`, `Authority` and `AuthorityHost` describe the callback. `EventId` groups its actions. `ActionId` identifies one action. `Rule`, `Script` and `TimeoutSeconds` describe the work.
- `Request` includes `Id`, `Requester`, `Properties`, `Attributes`, `Disposition`, `StatusCode`, `DispositionMessage` and `ResolvedUtc`. `Template` includes `Id`, `Source` and `Attributes`.
- `User` includes `Name` and available `Sid`, `DirectorySource`, `Attributes` and `MatchedGroups`. Directory values use the same `Text` and `Base64` objects as policy scripts. Check `MetadataWarning` when optional lookups fail.
- `Certificate` can contain the subject, issuer, serial number, thumbprint, UTC validity, encoded certificate and extensions. `DerBase64` contains public certificate data. Restrict access to queue files and any logs the script creates.

## Monitor the action queue

Each matching exit rule produces a JSON job in `Exit\Queue\Pending`. The task starts on event 200 and checks again every minute. A single dispatcher processes pending files in name order. It starts a separate process for each action, with a default timeout of 120 seconds. Change **Timeout (Seconds)** in **Edit Rule**.

### Check a job

1. In the Rule Editor on the CA, open **Events**. Set **Source** to **CertTailorExit** and enter the **Request ID**. Select `225` and copy the `ActionId` value from **Event Details**.
2. Paste the value into **Find** to follow that action. Choose **Refresh** (**F5**) after the next scheduled run.
3. In **Task Scheduler Library**, check **CertTailor Exit Actions** for the last run time and result. In **File Explorer**, compare the oldest files in `Pending` and `Failed` under `C:\Program Files\CertTailor\Exit\Queue`.

### Interpret the outcome

| Evidence | Meaning and action |
| --- | --- |
| 225 with no 230 | Queued but not started. Check task state, identity, logon rights, execution policy and folder permissions. |
| 230 followed by 231 | The script succeeded and its pending file was removed. Check the downstream change separately. |
| 202 or 203 | Inspect the failure and `Queue\Failed`. A timeout or a nonzero exit can fail the action. Failed files have no automatic retry. |
| 232 | The dispatcher could not move or delete a job. A successful side effect may already exist. Check for duplicates before continuing. |
| 233 or 234 | A batch stopped unexpectedly or another dispatcher holds the lock. Check the next batch and the oldest pending job. |

### Recover a failed action

1. Match the file's `ActionId` to events 225 and 230. Use `AttemptId` to distinguish individual runs. Verify whether the target already accepted the operation.
2. Correct the cause. Check the **currently installed** script and account. The job holds the captured data and script name, so a later attempt can execute updated code.
3. For a replay-safe action, preserve an audit copy and move the original failed JSON back to `Pending` under its original valid name. Check for a name collision first. Wait for the scheduled scan and confirm event 231 and the intended result.

> **Plan for repeat delivery.** Use `ActionId` as a deduplication key. Reconcile a nonrepeatable operation with its destination before replay. Never introduce untrusted or edited JSON into the worker's queue.

## Follow a request in the logs

1. In **Certification Authority**, note the issuing CA, request ID and time.
2. On that CA, open **CertTailor Rule Editor > Events**. It shows up to 500 matches from the local Application log, newest first. **Reset** clears filters and restores the last 24 hours.
3. Enter the **Request ID**. Widen **Time Range** for older requests. Select a row to read **Event Details**. Choose **Refresh** (**F5**) for new events.

![On the issuing CA, the Events tab finds 17 records for request 10 and shows the issued certificate in event 210](Images/events.png)

Use **Find** for a rule name, `VerificationId` (one attempt) or `ActionId` (one script). **Event ID** takes a numeric code. Review **Copy Details** output for sensitive data before sharing.

### What request 10 recorded

| Source | Events in order | Interpretation |
| --- | --- | --- |
| CertTailor | 102, 105, 106 twice | Windows approved the request. Both rules matched. |
| CertTailor | 107 three times, 108, 103 | CertTailor applied two subject edits, an extension and a lifetime limit. |
| CertTailorExit | 222, 223, 224, 225, 200 | The exit rule matched and queued the action. |
| CertTailorExit | 230, 210, 231 | The script logged the certificate. The job completed. |

Event 210's thumbprint matched [Maya's signed certificate](#verify-an-issued-certificate). The same `ActionId` links events 225, 230, 210 and 231.

## Troubleshoot enrollment

### Separate CA startup from policy failures

Open **Services** and check **Active Directory Certificate Services**. On the lab CA, the service showed **Running** several seconds before it accepted requests. In the Rule Editor on that CA, open **Events**, choose **Reset**, then **Refresh**. Look for `100` and, if enabled, `220` after the restart.

If startup still fails, set **Level** to **Error**. Open the relevant row and check **Event Details** for the authority, failing step and error type. For Windows CA errors, open **Event Viewer > Windows Logs > Application** and compare **CertificationAuthority** entries from the same time. The editor shows only **CertTailor** and **CertTailorExit** events.

| Symptom | Check next |
| --- | --- |
| Startup fails or there is no fresh event 100 | Check the selected policy, the installed rules, read access, template resolution, directory connectivity and event 1. Restore the last working configuration if necessary. |
| Registration fails | Check 303 on both sources for the failing step. Look for 110 (policy) or 227 (exit). Check the files, scripts, template and account. Use Windows Event Viewer if the editor is unavailable. |
| A request is pending or denied by Windows | Check template publication, Enroll permission, approval requirements and the effective template. A CertTailor field action cannot override the Windows decision. |
| An approved request has no edits | Check `AuditOnly` and `AuditRuleCount` in event 100. Check 104 for no assignments, 106 for matches, 113 for proposals and 115 for conflicts. |
| All accounts fail on one template | Check event 1 and `Step`. Confirm an enabled requester, unique lookup, readable inputs and allowable subject fields. Even fixed changes need an enabled AD account. |
| Preview differs from issuance | Compare the account, sample request properties, saved rule file, template, DC, replication state, service identity and actual certificate. Review scripts under both identities. |
| An action is missing | Check subscription event 220, template and event coverage, action 225 and worker 231. Use the queue procedure for a failed or stalled job. |

In the lab, a cold start before AD was reachable produced CA events 91, 44 and 9 and CertTailor event 1 with `LdapException`. After directory access returned, starting the service succeeded with the same rules. For **Issued** with an AD publication warning, check the user's directory record, **Cert Publishers** membership and replication separately.

## Save changes on the CA

For a rule change on an already registered module, use **File > Open** and **Save** in the Rule Editor. You can change criteria, transformations, template assignments, subscriptions and script settings without running registration again.

### Choose the correct copy

| File under `C:\Program Files\CertTailor` | Purpose |
| --- | --- |
| `Rules.xml` | Live policy used for template selection and certificate changes. |
| `Exit\ExitRules.xml` | Live exit subscriptions and settings for the worker. |
| `Tools\Rules.example.xml` and `Tools\ExitRules.example.xml` | Examples. Editing these files does not update the running CA. |

### Review and apply a change

1. Retain a protected copy of the current file. On the issuing server, open **CertTailor Rule Editor** with permission to update the installation. Choose **File > Open** and select the live file. Check the path and mode in the status bar.
2. Edit the rule in **Rule Library**. Review **Assigned Templates** before changing a shared rule. On **Templates**, verify assignments and order. Run **Preview** for included and excluded accounts. Check both the rule and **Policy > Audit Only** before saving. For exit rules, check each event and the affected queue.
3. Choose **File > Save**. To deploy a reviewed working copy, open it instead and use **File > Save As** to select the appropriate live file. Confirm the destination carefully. The editor validates an installed policy against the CA and checks installed exit scripts for an exit configuration.
4. When the status bar asks for a restart, restart **Active Directory Certificate Services** in `services.msc` during the change window. Open **Events** and choose **Refresh**. Verify `AuditOnly` and `AuditRuleCount` in policy event 100 or look for exit event 220. Enroll a pilot user and check the signed result.

If the editor reports that the file changed on disk, save the draft elsewhere. Reopen the current file and reconcile the edits. If validation fails, correct the reported field or missing script before saving again.

> **Changing the worker account affects the task at save time.** Allow an active batch to finish before saving a different **Service Account**. Check task identity and queue permissions afterward. For new scripts or module binaries, follow [Update or roll back](#update-or-roll-back).

## Update or roll back

### Upgrade the modules and tools

1. Back up the rules, scripts and CA settings. Keep the previous installer. [Review policy selection](#prepare-the-issuing-ca), let exit jobs finish and close the editor. For rule changes alone, [use the editor](#save-changes-on-the-ca).
2. Run the new MSI during a maintenance window. Confirm the **Exit Module** selection on **Custom Setup**. On an enterprise CA, setup validates the rules, updates the selected modules and activates CertTailor policy. A running CA restarts. **Repair** restores the installed tools without changing module selection.
3. Check the service and active modules. Review `301` and `100` in **Events**. With exit actions enabled, check `220`. Enroll a pilot user and verify the certificate and any expected actions.

If setup fails, look for `303` and the failing step. Event `305` records a recovery attempt. Check the active modules, scheduled task, files and service before retrying. Restore known good rules if validation failed.

### Change scripts or disable the exit

- **Scripts.** Review pending jobs and let current actions finish. In File Explorer, copy approved scripts to `C:\Program Files\CertTailor\Exit\Scripts`. A queued job uses the installed script at execution time. Use a new file name when old jobs must keep their original behavior. [Update the rule](#enable-exit-actions) and test a pilot action.
- **Disable.** In **Programs and Features**, select **CertTailor > Change**. Choose **Change** in the wizard. Click the icon beside **Exit Module** and choose **Entire feature will be unavailable**. Complete the wizard. Setup disables the task, removes CertTailor from the active exits and restarts a running CA. Check event `304` and [review retained jobs](#monitor-the-action-queue) before re-enabling.

### Restore a policy or remove CertTailor

- **Rules.** Open a saved copy and use **File > Save As** to restore the live file. Restart Certificate Services and repeat the pilot test.
- **Selection.** In **Certification Authority**, open the CA's **Properties > Policy Module > Select**. Choose the recorded previous policy, usually Windows Default. Restart Certificate Services and verify baseline enrollment. If the CA cannot start, use your CA recovery procedure.
- **Uninstall.** Removing CertTailor removes the tools and guide and disables the exit managed by setup. If setup switched the CA to CertTailor and it remains selected, removal restores the previous policy. A running CA restarts when modules change. Independent exits, live files, registrations, rules, scripts and queues remain.

## Reference for operators

### Application event IDs

| Source | IDs | Meaning |
| --- | --- | --- |
| CertTailor | 1, 100, 101 | Failure or denial, startup, shutdown. Event 1 also covers native policy errors. |
| CertTailor | 102 to 108 | Request evaluation, outcome, unassigned template, directory inputs, rule match, field processing and validity. |
| CertTailor | 109, 110, 111, 112 | Policy validation passed or failed, template selection, module management. |
| CertTailor | 113, 114, 115 | Audit proposal or skipped script, audit evaluation failure, matching rule conflict (either policy mode). |
| CertTailorExit | 200 to 204 | Work signaled, module failure, failed job, action error, independent lookup fallback. |
| CertTailorExit | 210 | The supplied sample script recorded an event. A custom script may log differently. |
| CertTailorExit | 220 to 225 | Startup, unassigned event, notification, inputs, match and queued action. |
| CertTailorExit | 226, 227, 228 | Validation passed or failed, notification processed without queued work. |
| CertTailorExit | 230 to 234 | Start, success, file operation failure, batch failure, dispatcher lock held. |
| Either module | 300 to 305 | Registration start, completion, validation, failure, exit disable and recovery attempt. |
| CertTailor | 400 series | Editor activity. Use `SessionId` to correlate saves, previews and errors. |

### Request properties and script field names

The unprefixed names are `RequesterName`, `RequestID`, `RequestType`, `SubmittedWhen` and `RequestAttributes`. The numeric fields use integers. Supply a UTC submission time for preview. For subject properties, prefix one of these names with `Subject.`, for example `Subject.CommonName`. Use the names without the prefix as `Subject` keys in a PowerShell result. In **Set Subject Field**, select the friendly label, such as **Organizational Unit** for `OrgUnit`.

```text
CommonName         Country             DeviceSerialNumber
DomainComponent    EMail               GivenName
Initials           Locality            Organization
OrgUnit            State               StreetAddress
SurName            Title               UnstructuredAddress
UnstructuredName
```

### Files to keep with a change

Keep a protected copy of the approved kit and its verification record, both live rule files if used, the installed exit scripts, the worker identity, the previous module selections and a signed pilot certificate. Record the CA name and request ID without copying user private keys.
