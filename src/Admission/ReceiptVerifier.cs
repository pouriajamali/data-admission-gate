using System.Text.Json;

namespace DataAdmission;

internal sealed record ReceiptCheck(string Schema, string Outcome, int ExitCode, string Reason, bool Reusable);

internal static class ReceiptVerifier
{
    // A caller supplies a trusted summary. This check compares its bindings to
    // the current local bundle and performs no new assessment or acknowledgment.
    public static ReceiptCheck Run(string bundlePath, string receiptPath)
    {
        receiptPath = Safe.Normalize(receiptPath);
        var input = Bundle.Capture(bundlePath);
        Safe.Separate(input.Root, receiptPath);
        byte[] receiptBytes = Safe.Read(receiptPath, Contract.JsonOutputLimit);
        using var document = Contract.Document(receiptBytes, Contract.JsonOutputLimit);
        JsonElement receipt = document.RootElement;
        string? version = ReadVersion(receipt);
        string datasetHash = Contract.Sha(Contract.Text(receipt, "dataSha256"));
        string policyHash = Contract.Sha(Contract.Text(receipt, "policySha256"));
        var decisionHash = receipt.GetProperty("decisionSha256");
        string? expectedDecision = decisionHash.ValueKind == JsonValueKind.Null ? null : Contract.Sha(Contract.Text(receipt, "decisionSha256"));
        string outcome = Contract.Text(receipt, "outcome");
        if (outcome is not ("ADMIT" or "HOLD" or "REJECT") ||
            Contract.Integer(receipt, "exitCode") != (outcome == "ADMIT" ? 0 : 2))
            throw new Problem("RECEIPT_INVALID_RESULT");

        if (!IsTrue(receipt, "complete") || outcome != "ADMIT")
            return Reject("RECEIPT_NOT_ADMIT");

        if (datasetHash != input.Hash("input.csv"))
            return Reject("DATASET_CHANGED");
        var policy = Policy.Parse(input.Files["policy.json"]);
        if (version != policy.Version)
            return Reject("POLICY_VERSION_CHANGED");
        if (policyHash != input.Hash("policy.json"))
            return Reject("POLICY_CONTENT_CHANGED");
        if (!input.Files.TryGetValue("owner-decision.json", out byte[]? decisionBytes) ||
            expectedDecision != Contract.Hash(decisionBytes))
            return Reject("OWNER_DECISION_CHANGED");

        var decision = OwnerDecision.Parse(decisionBytes);
        if (!IsTrue(receipt, "ownerDecisionAcknowledged") || !IsTrue(receipt, "decisionBindingMatches") ||
            decision.DatasetSha256 != datasetHash || decision.PolicySha256 != policyHash ||
            decision.Purpose != Contract.Purpose || decision.Provenance != "allow" || decision.UseLicense != "allow")
            return Reject("RECEIPT_OWNER_BINDING_INVALID");

        foreach (string axis in new[] { "rowQuality", "coverage", "freshness", "provenance", "useLicense" })
        {
            var evidence = receipt.GetProperty(axis);
            Contract.Fields(evidence, "status", "basis", "reason");
            if (Contract.Text(evidence, "status") != "PASS")
                return Reject("RECEIPT_AXIS_NOT_PASS");
        }

        input.Recheck();
        if (!Safe.Read(receiptPath, Contract.JsonOutputLimit).AsSpan().SequenceEqual(receiptBytes))
            throw new Problem("RECEIPT_CHANGED");
        return new("data-admission-receipt-check-v1", "MATCH", 0, "RECEIPT_MATCH", true);
    }

    private static string? ReadVersion(JsonElement receipt)
    {
        if (receipt.ValueKind != JsonValueKind.Object)
            throw new Problem("RECEIPT_INVALID");
        string schema = Contract.Text(receipt, "schema");
        if (schema is not (Contract.LegacyReport or Contract.VersionedReport))
            throw new Problem("RECEIPT_SCHEMA_UNSUPPORTED");

        string[] fields = ["schema", "version", "toolBuild", "complete", "outcome", "exitCode", "profile", "purpose",
            "dataSha256", "policySha256", "decisionSha256", "ownerDecisionAcknowledged", "decisionBindingMatches",
            "rowQuality", "coverage", "freshness", "provenance", "useLicense", "coverageDetails", "freshnessDetails",
            "privateArtifacts", "vendorRevision", "csvSourceProvenance", "identity", "authenticity", "legalRights",
            "originalSoftwareLicense", "scope"];
        Contract.Fields(receipt, schema == Contract.VersionedReport ? [.. fields, "policyVersion"] : fields);
        if (Contract.Text(receipt, "profile") != Contract.Profile || Contract.Text(receipt, "purpose") != Contract.Purpose)
            throw new Problem("RECEIPT_PROFILE_UNSUPPORTED");
        return schema == Contract.VersionedReport ? Contract.Label(Contract.Text(receipt, "policyVersion")) : null;
    }

    private static bool IsTrue(JsonElement receipt, string field) => receipt.GetProperty(field).ValueKind == JsonValueKind.True;
    private static ReceiptCheck Reject(string reason) => new("data-admission-receipt-check-v1", "REJECT", 2, reason, false);
}
