<#
.SYNOPSIS
Records a matching certificate event in the local Application log.
.PARAMETER EventData
Contains Event, Authority, OccurredUtc, EventId, ActionId, Rule, Script, Request, User, Template,
Certificate, Revocation and TimeoutSeconds. Request contains the original properties, named attributes and disposition.
Certificate, when available, includes the signed DER, thumbprint, validity, subject, issuer and extensions.
Configured AD attributes contain arrays of Text and Base64 values. Dates are UTC. Scripts that change
external state can use ActionId to recognize a delivery repeated after a dispatcher interruption.
#>
param([Parameter(Mandatory)]$EventData)

$record = [ordered]@{
    Event = $EventData.Event
    Authority = $EventData.Authority
    RequestId = $EventData.Request.Id
    Requester = $EventData.Request.Requester
    Template = $EventData.Template.Id
    Thumbprint = $EventData.Certificate.Thumbprint
    Rule = $EventData.Rule
    ActionId = $EventData.ActionId
}
Write-EventLog -LogName Application -Source CertTailorExit -EntryType Information -EventId 210 -Message (
    $record | ConvertTo-Json -Compress)
