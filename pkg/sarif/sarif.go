package sarif

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Version is the SARIF specification version Draugr emits.
const Version = "2.1.0"

const schemaURL = "https://json.schemastore.org/sarif-2.1.0.json"

// The types below mirror the subset of the SARIF 2.1.0 JSON structure that Draugr
// produces and consumes.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool sarifTool `json:"tool"`
	// AutomationDetails names which analysis this run is, among several over one commit. Set from
	// MarshalOptions.AutomationID, and absent when that is empty.
	AutomationDetails *sarifAutomationDetails `json:"automationDetails,omitempty"`
	Results           []sarifResult           `json:"results"`
	// Invocations is the run's account of its own execution, written from
	// MarshalOptions.Notifications and absent where there are none.
	Invocations sarifInvocations `json:"invocations,omitempty"`
	// OriginalURIBaseIDs declares what Draugr's relative result paths are relative to. Required
	// by the SARIF spec whenever relative URI references are used; it's what lets an editor's
	// viewer resolve a finding onto a file in the open workspace instead of asking the reader.
	OriginalURIBaseIDs map[string]sarifArtifact `json:"originalUriBaseIds,omitempty"`
	// Properties carries what the scanners said about the run itself. SARIF defines a property
	// bag on a run for exactly this, so the benchmark a report was measured against travels to
	// any consumer that reads SARIF rather than only to Draugr's own reporters.
	Properties *sarifRunProperties `json:"properties,omitempty"`
	// Taxonomies are the classification schemes the rules below reference, CIS controls, CWEs.
	// SARIF's own mechanism for saying "these two rules are about the same thing", which is what lets
	// a consumer group findings across tools without guessing from rule ids.
	Taxonomies []sarifTaxonomy `json:"taxonomies,omitempty"`
}

// sarifAutomationDetails is SARIF's runAutomationDetails, of which Draugr writes the id.
//
// GitHub reads the id as "category/run-id", split on the last "/", so a string with no "/" in it
// is all run id and no category. Draugr's ends in one. See report.AutomationID for what goes in
// it and why it has to be stable.
type sarifAutomationDetails struct {
	ID string `json:"id"`
}

// sarifRunProperties is Draugr's run-level property bag.
type sarifRunProperties struct {
	Provenance []sarifProvenance `json:"draugr/provenance,omitempty"`
	// Decided lists the classifications this run reached a verdict on, so a consumer can tell a
	// control that was checked and found clean from one nobody examined. SARIF has no field for
	// it; the property bag is where a producer puts what the schema does not model.
	Decided []sarifDecidedTaxon `json:"decided,omitempty"`
	// Consulted lists the exploitability datasets the run had loaded. Same argument as Decided:
	// a consumer cannot tell "not on KEV" from "KEV was not consulted" without it.
	Consulted []Consulted `json:"consulted,omitempty"`
	// UnsettledChecks are the checks a scanner left for a person. They are not results, because
	// nothing failed and nothing in the target clears them, and a consumer counting results would
	// count them as findings.
	UnsettledChecks []UnsettledCheck `json:"unsettledChecks,omitempty"`
}

// sarifProvenance mirrors Provenance in the property bag. Written as an object per tool rather
// than flattened, for the same reason the type is a slice: two scanners have two answers.
type sarifProvenance struct {
	Tool    string `json:"tool"`
	Version string `json:"version,omitempty"`
	// Component is the component a coverage statement is about; see Provenance.Component.
	Component string            `json:"component,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	// Detail is what the scanner recorded per item, kept apart from the run's own summary so a
	// consumer reading one is not reading a list as long as the inventory.
	Detail map[string]string `json:"detail,omitempty"`
}

// runProperties renders provenance into the bag, or nil when there is nothing to say.
//
// The fields become an object here, unlike the ordered slice they are internally: JSON object
// keys have no order a consumer can rely on, so pretending otherwise would be a promise the
// format cannot keep. Order is a rendering concern, and this is not the rendering.
func runProperties(entries []Provenance, decided []Taxon, consulted []Consulted, unsettled []UnsettledCheck) *sarifRunProperties {
	if len(entries) == 0 && len(decided) == 0 && len(consulted) == 0 && len(unsettled) == 0 {
		return nil
	}
	out := make([]sarifProvenance, 0, len(entries))
	for _, p := range entries {
		sp := sarifProvenance{Tool: p.Tool, Version: p.Version, Component: p.Component}
		if len(p.Fields) > 0 {
			sp.Fields = make(map[string]string, len(p.Fields))
			for _, f := range p.Fields {
				sp.Fields[f.Key] = f.Value
			}
		}
		if len(p.Detail) > 0 {
			sp.Detail = make(map[string]string, len(p.Detail))
			for _, f := range p.Detail {
				sp.Detail[f.Key] = f.Value
			}
		}
		out = append(out, sp)
	}
	props := &sarifRunProperties{Provenance: out, Consulted: consulted, UnsettledChecks: unsettled}
	for _, t := range decided {
		props.Decided = append(props.Decided, sarifDecidedTaxon{
			Taxonomy: t.Taxonomy, ID: t.ID, Version: t.Version,
		})
	}
	return props
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name string `json:"name"`
	// Version is the Draugr that produced this run. SARIF's own field for it, so a consumer asking
	// what analyzed a commit reads it where every other analyzer puts it. Two reports a month apart
	// can differ because the code changed or because Draugr did, and without this there is nothing
	// in either document to tell a reader which.
	Version string      `json:"version,omitempty"`
	Rules   []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// The descriptive fields. GitHub code scanning renders shortDescription, fullDescription and help
	// beside a result; SARIF viewers additionally link helpUri. Draugr doesn't author these. It
	// relays what the scanner published, which is the difference between a reader seeing "DS-0002"
	// and seeing what DS-0002 means.
	ShortDescription     *sarifMessage    `json:"shortDescription,omitempty"`
	FullDescription      *sarifMessage    `json:"fullDescription,omitempty"`
	Help                 *sarifMessage    `json:"help,omitempty"`
	HelpURI              string           `json:"helpUri,omitempty"`
	DefaultConfiguration *sarifRuleConfig `json:"defaultConfiguration,omitempty"`
	Properties           *sarifProperties `json:"properties,omitempty"`
	// Relationships point at the taxa this rule implements, by index into run.taxonomies.
	Relationships []sarifRelationship `json:"relationships,omitempty"`
}

// sarifTaxonomy is one classification scheme and the taxa within it that this run references.
// sarifDecidedTaxon is one classification a run settled, with the scanner that settled it.
type sarifDecidedTaxon struct {
	Taxonomy string `json:"taxonomy"`
	ID       string `json:"id"`
	Version  string `json:"version,omitempty"`
}

type sarifTaxonomy struct {
	Name            string       `json:"name"`
	Version         string       `json:"version,omitempty"`
	GUID            string       `json:"guid,omitempty"`
	Taxa            []sarifTaxon `json:"taxa"`
	IsComprehensive bool         `json:"isComprehensive"`
}

// sarifTaxon is one classification, a CIS control, a CWE.
type sarifTaxon struct {
	ID               string        `json:"id"`
	Name             string        `json:"name,omitempty"`
	ShortDescription *sarifMessage `json:"shortDescription,omitempty"`
}

// sarifRelationship links a rule to a taxon it implements.
type sarifRelationship struct {
	Target sarifReportingDescriptorRef `json:"target"`
	Kinds  []string                    `json:"kinds"`
}

// sarifReportingDescriptorRef addresses a taxon within one of the run's taxonomies.
type sarifReportingDescriptorRef struct {
	ID            string       `json:"id"`
	Index         int          `json:"index"`
	ToolComponent sarifToolRef `json:"toolComponent"`
}

// sarifToolRef names which taxonomy a reference points into, by index.
type sarifToolRef struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
}

// text returns m's text, tolerating a nil message so callers can read optional fields inline.
func (m *sarifMessage) text() string {
	if m == nil {
		return ""
	}
	return m.Text
}

// message wraps s as a SARIF message, or nil when there's nothing to say.
func message(s string) *sarifMessage {
	if s == "" {
		return nil
	}
	return &sarifMessage{Text: s}
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

// sarifProperties carries the property-bag fields Draugr reads/writes. "security-severity"
// is the SARIF/GitHub convention for a numeric CVSS-style score, serialized as a string;
// "priority" is Draugr's computed action band.
type sarifProperties struct {
	SecuritySeverity string `json:"security-severity,omitempty"`
	Priority         string `json:"priority,omitempty"`
	// Detail is read back, so a report re-read by `draugr diff` keeps the sentence it left with.
	Detail string `json:"detail,omitempty"`
	// Title is the rule's title where the result's message.text is the finding's own sentence
	// instead (see sarifMessageOf). Read back as the finding's message, so a report written and
	// re-read keeps the identity, the row and the action it left with.
	Title string `json:"title,omitempty"`
	// Tool is the originating scanner (e.g. "trivy", "semgrep"). Draugr reports as a single
	// "Draugr" SARIF tool; this preserves per-finding attribution to the scanner that found it.
	Tool string `json:"tool,omitempty"`
	// Control is the check that produced the finding. It survives the file because the merged
	// document is all a consumer gets: without it, two controls reporting one rule id are
	// indistinguishable, and anything grouping by rule alone reports one item of work where
	// there are two.
	Control string `json:"control,omitempty"`
	// Component is the part of the application the finding belongs to. A location alone is ambiguous
	// once a descriptor has more than one component, and it is what makes the priority checkable. The
	// band comes from that component's declared classification.
	Component string `json:"component,omitempty"`
	// Exposure and Criticality are that component's declared classification, the two inputs to the
	// band that come from the descriptor rather than from the scanner. They survive the file for the
	// reason Repository does, and for one more: naming the component makes the band checkable only if
	// the reader also has the descriptor, and the descriptor in the repository today is not
	// necessarily the one that produced this finding.
	Exposure    string `json:"exposure,omitempty"`
	Criticality string `json:"criticality,omitempty"`
	// Fingerprint is the finding's identity, Result.Fingerprint, written so a reader joining
	// report.json's actions to the findings they clear needs no copy of how it is computed. Derived
	// from the result's own fields, so it is not read back.
	Fingerprint string `json:"fingerprint,omitempty"`
	// UpgradePolicy is the component's fixes.upgrade, which the fix list splits this finding's
	// upgrade by. Absent for the default, major.
	UpgradePolicy string `json:"upgradePolicy,omitempty"`
	// UpgradePolicyFrom is the descriptor key that set UpgradePolicy.
	UpgradePolicyFrom string `json:"upgradePolicyFrom,omitempty"`
	// Labels are the component's own metadata, so a consumer holding many components can narrow to
	// the ones somebody is answerable for. The organization's vocabulary rather than Draugr's, and
	// no key here is privileged or read.
	Labels map[string]string `json:"labels,omitempty"`
	// Repository is which repository the finding was found in, for a component holding more than
	// one. Part of a finding's identity, so it has to survive the file: a report is written and
	// read back by `draugr diff`, and an identity that only exists in memory is not one.
	Repository string `json:"repository,omitempty"`
	// Package is the dependency the finding is about, when it is about one. It has to survive the
	// file for the same reason Repository does: a report is written and read back by `draugr diff`
	// and by the formats a platform consumes, and a fact that only exists in memory is one every
	// one of those has to do without.
	Package *Package `json:"package,omitempty"`
	// Module is the downloaded Terraform module a finding lies in. It survives the file because the
	// finding's identity includes it, and because the location alone names the block that called
	// the module and not the setting inside it.
	Module *Module `json:"module,omitempty"`
	// PrivilegeDrop is Result.PrivilegeDrop. It survives the file because the order a report lists
	// findings in reads it, and because it is the scanner's evidence a reader checks the order against.
	PrivilegeDrop *PrivilegeDrop `json:"privilegeDrop,omitempty"`
	// BaseUser is Result.BaseUser, and survives the file for the reason PrivilegeDrop does.
	BaseUser *BaseUser `json:"baseUser,omitempty"`
	// Image and OperatingSystem describe the container a finding was found in. They survive the file
	// for the reason Repository does. A report is written and read back by `draugr diff` and by every
	// platform format, and a fact that exists only in memory is one all of them have to do without.
	// GitLab's container-scanning schema requires both, and neither can be guessed: a required field
	// filled with something plausible is a claim a platform will render, attribute to Draugr, and act
	// on in a policy.
	Image            string `json:"image,omitempty"`
	OperatingSystem  string `json:"operatingSystem,omitempty"`
	OSEndOfLife      bool   `json:"osEndOfLife,omitempty"`
	ProviderOperated bool   `json:"providerOperated,omitempty"`
	BuiltUpstream    bool   `json:"builtUpstream,omitempty"`
	// Historical marks a finding from a commit rather than the current tree. A history finding's
	// path is the one the file had in that commit, and it may no longer exist. A consumer reading
	// this file without the mark sees a finding at a path the checkout does not have and takes it
	// for one already fixed, when a credential in history is still readable by anyone who can clone
	// and still needs rotating.
	Historical bool `json:"historical,omitempty"`
	// NonShipping is Result.NonShipping: the kind of directory, docs, example or test, the finding's
	// file sits under. It survives the file because the order a report lists findings in reads it, and
	// a report read back by `draugr diff` has to list them as the run did.
	NonShipping string `json:"nonShipping,omitempty"`
	// Aside is Result.Aside. It survives the file for the same reason NonShipping does: the order a
	// report lists findings in reads it.
	Aside string `json:"aside,omitempty"`
	// Scanner is Result.Scanner. It survives the file because the HTML report names a finding's
	// scanner by it, and a report read back by `draugr diff` has to name it as the run did.
	Scanner string `json:"scanner,omitempty"`
	// Platforms is Result.Platforms. It survives the file because it says why code the machine's own
	// build leaves out was read at all, and a report read back by `draugr diff` has to say it too.
	Platforms []string `json:"platforms,omitempty"`
	// DetectSecretsBaseline is Result.DetectSecretsBaseline. It survives the file because which
	// findings the setting sets aside reads it, and a report read back by `draugr diff` has to set
	// aside the same ones.
	DetectSecretsBaseline bool `json:"detectSecretsBaseline,omitempty"`
	// Undecided is Result.Undecided: a check the scanner referred to a person rather than decided. It
	// survives the file because it decides which of two scanners' copies of a check is counted.
	Undecided bool `json:"undecided,omitempty"`
	// Objects is Result.Objects: every object a finding listing a set of them stands for. It
	// survives the file because `draugr diff` reads it to tell a check that gained an object from
	// one that was fixed, and the diff reads this file.
	Objects []string `json:"objects,omitempty"`
	// ImageBuiltUpstream is what BuiltUpstream was called while it only described images. Read on
	// input and never written, so a report produced by an older release still loads with the fact
	// intact, a finding that silently became the reader's to fix is worse than one that fails to
	// parse.
	ImageBuiltUpstream bool `json:"imageBuiltUpstream,omitempty"`
	// Layer survives the file for the same reason: it is what separates a finding this component
	// introduced from one it inherited, and that answer is worth as much on the second read as
	// on the first.
	Layer *Layer `json:"layer,omitempty"`
	// Reachability is what a reachability analyzer concluded about this finding, including the
	// call path where there is one. It survives the file for the reason Package does, and for
	// one more: a reachability verdict without its evidence is the claim readers are told to
	// reject, and the evidence is the part a platform has no other way to get.
	Reachability *Reachability `json:"reachability,omitempty"`
	// Shipped is what the binaries built from the finding's dependency file install of its package.
	// It survives the file for the reason Reachability does: it moved the band.
	Shipped *Shipped `json:"shipped,omitempty"`
	// Escalation is why a finding's band is higher than its own severity would give, the dataset that
	// fired, the fact it asserted, and the day it was fetched.
	//
	// It survives the file for the reason Reachability does, and for one more: escalation is the
	// enrichment most likely to be argued with, because it moves a finding up. "KEV said so" is
	// not something a reader can check; "on KEV, as of 2026-08-22" is. A consumer that can see the
	// band and not the reason has to take the band on trust.
	Escalation *Escalation `json:"escalation,omitempty"`
	// Exploited is the catalog of observed exploitation that lists the finding's CVE, whether or not
	// the listing moved its band. It survives the file because the fix list ranks by it, and a report
	// read back from this file has to order its actions the way the run did.
	Exploited *Match `json:"exploited,omitempty"`
	// DistroStatement is Result.DistroStatement: the distribution's statement that held the band, with the
	// tracker page a reader checks it against.
	DistroStatement *DistroStatement `json:"distroStatement,omitempty"`
	// CVELookup is the CVE an advisory database lists for a finding that named none. It survives the
	// file beside Escalation, which names that CVE and would otherwise not say where it came from.
	CVELookup *CVELookup `json:"cveLookup,omitempty"`
	// Correlation says another scanner reported this same flaw: on the finding that is counted it
	// names who else found it, and on the others it names the one they are counted under.
	//
	// It survives the file because the count depends on it and nothing else in the document does.
	// Every counter inside Draugr skips a copy; a consumer reading this file had no way to, so a
	// project enabling a second matcher saw its alerts double while the console said the number
	// had not moved. GitHub code scanning opens one alert per result, so nine vulnerabilities
	// became eighteen alerts, and dismissing one left its twin open under the other tool's rule
	// id.
	//
	// SARIF has `suppressions` for the excused case and nothing for this one, so it goes in the
	// property bag beside `priority` and the rest.
	Correlation *Correlation `json:"correlation,omitempty"`
	// Rating is the scanner's own rating of the finding, where it decided the severity: the fields as
	// the scanner wrote them and the severity Draugr's table gives them. The level beside it stays
	// the scanner's, so a consumer reading both can see what each said, except on a `secrets`
	// finding, whose level is `error` and whose rating holds the level the scanner wrote.
	//
	// Namespaced, unlike its neighbors, because this bag is also read from files other tools wrote,
	// and a key as plain as "rating" is one a tool may well use for something else. A string where
	// this expects an object would fail the whole file.
	Rating *Rating `json:"draugr/rating,omitempty"`
	// DistroRating is Result.DistroRating. It survives the file so that a reader of the SARIF alone
	// sees what the scan showed.
	DistroRating *DistroRating `json:"distroRating,omitempty"`
	// PriorityFloor is why a band did not fall as far as the component's classification alone would
	// have taken it, the control that said this finding is not bounded by where it sits.
	//
	// Computed, printed on the terminal, and until now dropped on the way out. A reader of the
	// report saw a P2 on a supporting internal component with nothing accounting for it, which is
	// the same gap `escalation` was added to close for the other direction.
	PriorityFloor string `json:"priorityFloor,omitempty"`
	// PriorityCap is Result.PriorityCap, kept so a report read back shows why the band was lowered.
	PriorityCap string `json:"priorityCap,omitempty"`
	// SeverityFloor is the minimum severity the control holds its findings at, where it raised this
	// one's rating. It survives the file because the gate on new findings reads the ranked severity
	// back from here, and without it a floored finding is judged at the rating the run did not use.
	SeverityFloor Severity `json:"severityFloor,omitempty"`
	// CWE is Result.CWE, the CWE ids a converter or a tool's own file stated for the flaw.
	CWE []string `json:"cwe,omitempty"`
	// Converter is Result.Converter: which converter wrote the finding and which properties it set.
	// It survives the file for the reason Escalation does, since the properties it vouches for move a
	// finding's band and its package, and a reader of the file should see whose word they are.
	// Namespaced, as Rating is, because this bag is also read from other tools' files.
	Converter *Converter `json:"draugr/converter,omitempty"`
	// WriteAccess is Result.WriteAccess: the values that held a shell-injection finding at P4, or why
	// it kept its band. It survives the file for the reason Reachability does, since it is the
	// evidence for a band it moved. Namespaced, as Rating is, because this bag is also read from other
	// tools' files.
	WriteAccess *WriteAccess `json:"draugr/writeAccess,omitempty"`
	// Tags are rule-level labels. Draugr tags each rule with "scanner:<name>" so consumers
	// (e.g. GitHub code scanning) surface which underlying scanner produced a finding.
	Tags []string `json:"tags,omitempty"`
}

type sarifResult struct {
	RuleID  string       `json:"ruleId,omitempty"`
	Level   string       `json:"level,omitempty"`
	Message sarifMessage `json:"message"`
	// PartialFingerprints is SARIF's own field, not a Draugr property. It goes here rather than in
	// the property bag because consumers read it from here, GitHub code scanning uses it to decide
	// that an alert in this run is the same alert as one in the last.
	PartialFingerprints map[string]string  `json:"partialFingerprints,omitempty"`
	Locations           []sarifLocation    `json:"locations,omitempty"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          *sarifProperties   `json:"properties,omitempty"`
}

// sarifSuppression marks a result the author or tool has suppressed (e.g. Semgrep's
// in-source `nosem` comments). A result with any suppression is not an active finding.
type sarifSuppression struct {
	Kind string `json:"kind"`
	// Status is the team's decision about the request to suppress (SARIF 3.35.3). Read so that a
	// rejected or underReview suppression never sets a finding aside; Draugr writes none.
	Status string `json:"status,omitempty"`
	// Justification is why. SARIF makes it optional; Draugr always writes one for the
	// suppressions it creates, because an exclusion without a stated reason is how a scanner
	// gets quietly defanged.
	Justification string `json:"justification,omitempty"`
	// Properties carries where the decision is written and when it lapses.
	//
	// SARIF has no field for either, and the spec's property bag is where a producer puts what the
	// schema does not model. They go here rather than being folded into the justification text
	// because a consumer should be able to read each as a value, which a report can be filtered
	// and audited by, and a value inside a sentence cannot be.
	Properties *sarifSuppressionProperties `json:"properties,omitempty"`
}

// sarifSuppressionProperties holds Draugr's suppression metadata in SARIF's property bag.
type sarifSuppressionProperties struct {
	// UnverifiedAcceptedBy and AcceptedBy are the keys earlier releases wrote a descriptor rule's
	// typed name under, read and never written. A suppression carrying either with no Origin was a
	// rule in the descriptor, so a baseline from one of those releases still reads as the decision
	// it recorded.
	UnverifiedAcceptedBy string `json:"unverifiedAcceptedBy,omitempty"`
	AcceptedBy           string `json:"acceptedBy,omitempty"`
	Expires              string `json:"expires,omitempty"`
	// Origin, Author and Asserted describe a claim imported from somebody else's VEX document.
	//
	// Carried into the property bag because a consumer reading this SARIF has to be able to tell a
	// decision this project made from one it accepted on a supplier's word, and without these the
	// two are the same "external" suppression with a reason attached.
	Origin   string `json:"origin,omitempty"`
	Author   string `json:"author,omitempty"`
	Asserted string `json:"asserted,omitempty"`
	// Source is the file the exclusion was written in. Carried for the reason the field exists:
	// splitting exclusions across files is only safe if the report can still say which file
	// authorized each one, and a consumer reading this SARIF is exactly who has to answer that.
	Source string `json:"source,omitempty"`
	// StatementID and Digest name the VEX statement and the exact document an imported claim came
	// from, so a consumer can quote the one to its supplier and tell revisions of the other apart.
	StatementID string `json:"statementId,omitempty"`
	Digest      string `json:"digest,omitempty"`
	// EveryVersion is an imported claim about every version of the package.
	EveryVersion bool `json:"everyVersion,omitempty"`
	// Line is the line in Source the exclusion starts at.
	Line int `json:"line,omitempty"`
	// VEXStatus and VEXJustification are what the exclusion declared the suppression means as a claim
	// about the product, read back so a VEX document or the accepted findings made from this file
	// state the claim the run recorded rather than the reading that says less.
	VEXStatus        string `json:"vexStatus,omitempty"`
	VEXJustification string `json:"vexJustification,omitempty"`
	// Service is the service an imported alert was dismissed in, so a report read back still says
	// who dismissed it there. Namespaced, as the result's Rating is, because a finding whose
	// suppression names a service is kept apart from the other copies of its flaw, and a plain key
	// another tool happened to write would do that on its say-so.
	Service string `json:"draugr/service,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri,omitempty"`
	// URIBaseID names the entry in the run's originalURIBaseIDs that URI is relative to.
	URIBaseID string `json:"uriBaseId,omitempty"`
	// Description explains a base id to a human reader when we can't give it a concrete uri.
	Description *sarifMessage `json:"description,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine,omitempty"`
	// EndLine is read and never written: Location.EndLine says why.
	EndLine int `json:"endLine,omitempty"`
}

// driverName is the single SARIF tool Draugr reports as. Draugr is an orchestrator that
// normalizes many scanners into one report, so it presents as one tool; each finding keeps its
// originating scanner in properties.tool. This gives consumers (e.g. GitHub code scanning) a
// single "Draugr" analysis tool instead of one per underlying scanner.
const driverName = "Draugr"

// MarshalOptions tunes how a report is serialized. The zero value is the default: indented,
// with everything a person or an editor might want.
type MarshalOptions struct {
	// Compact drops what only a human reads, indentation, and the rule prose relayed from the
	// scanner, while keeping the report valid SARIF.
	//
	// It exists for a consumer that is going to *act* on the report rather than read it,
	// typically an agent paying for every byte of context. Rule descriptions and remediation
	// text are the bulk of a Draugr report (61% of it, measured on this repo), and a reader
	// that can follow a link doesn't need them inlined. So helpUri survives compaction and the
	// prose doesn't: keep the pointer, drop the paragraphs.
	Compact bool
	// AutomationID is written to runs[].automationDetails.id, which is how a consumer tells two
	// analyses of one commit apart. Empty writes no automationDetails at all, which is what a
	// report carried before this existed and what a scan with nothing to name still produces.
	//
	// See report.AutomationID for what Draugr puts in it, and for what GitHub code scanning does
	// to an upload that carries none.
	AutomationID string
	// ToolVersion is the Draugr that produced the run, written to the run's tool driver. Empty
	// writes no version, which is what a report built outside a Draugr run carries.
	ToolVersion string
	// Notifications are the conditions the run reports about itself, written to
	// runs[].invocations[].toolExecutionNotifications, with executionSuccessful false where any is
	// at level error. Compact keeps them, because they are what says the results are incomplete. None
	// writes no invocations at all. FromSARIF does not read them back.
	Notifications []Notification
	// Provenance is what the run states about itself beyond what its scanners stated, written
	// after the report's own entries. FromSARIF reads them back as the report's Provenance.
	Provenance []Provenance
}

// MarshalSARIF serializes the report to standard SARIF 2.1.0 JSON as a single "Draugr" run,
// with each result's originating scanner recorded in its property bag ("tool").
func (r Report) MarshalSARIF() ([]byte, error) {
	return r.MarshalSARIFWith(MarshalOptions{})
}

// MarshalSARIFWith is MarshalSARIF with explicit options.
func (r Report) MarshalSARIFWith(opts MarshalOptions) ([]byte, error) {
	run := sarifRun{
		Tool:    sarifTool{Driver: sarifDriver{Name: driverName, Version: opts.ToolVersion}},
		Results: []sarifResult{},
	}
	if opts.AutomationID != "" {
		run.AutomationDetails = &sarifAutomationDetails{ID: opts.AutomationID}
	}
	provenance := r.Provenance
	if len(opts.Provenance) > 0 {
		provenance = append(slices.Clip(r.Provenance), opts.Provenance...)
	}
	run.Properties = runProperties(provenance, r.Decided, r.Consulted, r.UnsettledChecks)
	var relativeNotification bool
	run.Invocations, relativeNotification = invocationsOf(opts.Notifications)
	if relativeNotification {
		run.OriginalURIBaseIDs = originalURIBaseIDs()
	}
	// Track which scanner(s) produced each ruleId so the emitted rules[] can carry a "scanner:<name>"
	// tag, the only place GitHub code scanning surfaces the underlying tool.
	ruleScanners := map[string]map[string]bool{}
	var ruleOrder []string
	for _, res := range r.Results {
		tool := res.Tool
		if tool == "" {
			tool = r.Tool
		}
		if res.RuleID != "" {
			if ruleScanners[res.RuleID] == nil {
				ruleScanners[res.RuleID] = map[string]bool{}
				ruleOrder = append(ruleOrder, res.RuleID)
			}
			if tool != "" {
				ruleScanners[res.RuleID][tool] = true
			}
		}
		text, title := sarifMessageOf(res, r.Rules[res.RuleID])
		sr := sarifResult{
			RuleID:              res.RuleID,
			Level:               string(res.Level),
			Message:             sarifMessage{Text: text},
			PartialFingerprints: res.PartialFingerprints,
		}
		// A suppressed finding is still emitted, marked. Deleting it would leave no trace that
		// anything was excluded; this way the evidence survives and only the verdict changes.
		// GitHub code scanning does not read it, so the github publisher dismisses the alert
		// itself after the upload.
		if s := res.Suppression; s != nil {
			sup := sarifSuppression{Kind: s.Kind, Justification: s.Justification}
			if s.Expires != "" || s.Origin != "" || s.Author != "" || s.Asserted != "" || s.Source != "" ||
				s.StatementID != "" || s.Digest != "" || s.EveryVersion || s.Line != 0 ||
				s.VEXStatus != "" || s.VEXJustification != "" || s.Service != "" {
				sup.Properties = &sarifSuppressionProperties{
					Expires: s.Expires,
					Origin:  s.Origin, Author: s.Author, Asserted: s.Asserted, Source: s.Source,
					StatementID: s.StatementID, Digest: s.Digest, EveryVersion: s.EveryVersion, Line: s.Line,
					VEXStatus: s.VEXStatus, VEXJustification: s.VEXJustification, Service: s.Service,
				}
			}
			sr.Suppressions = []sarifSuppression{sup}
		}
		if res.Location.URI != "" {
			art := sarifArtifact{URI: res.Location.URI}
			// Only a repo-relative path needs a base to resolve against; an absolute URI
			// (a container image ref, a host) already stands on its own.
			if isRelativeURI(res.Location.URI) {
				art.URIBaseID = uriBaseID
				run.OriginalURIBaseIDs = originalURIBaseIDs()
			}
			loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: art}}
			if res.Location.StartLine > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: res.Location.StartLine}
			}
			sr.Locations = append(sr.Locations, loc)
		}
		// Image and OperatingSystem are in the condition because they are the whole content of a
		// container-scanning finding: writing the block only for a tool, a score or a priority
		// would drop them for any finding carrying nothing else.
		if tool != "" || res.Detail != "" || res.Control != "" || res.Escalation != nil || res.Exploited != nil || res.CVELookup != nil || res.Rating != nil || res.DistroRating != nil || res.DistroStatement != nil || res.PriorityFloor != "" || res.PriorityCap != "" || res.SeverityFloor != "" || res.HasScore ||
			res.Priority != "" || res.Image != "" || res.Correlation != nil ||
			res.OperatingSystem != "" || res.Layer != nil || res.OSEndOfLife ||
			res.ProviderOperated || res.BuiltUpstream || res.Historical || res.NonShipping != "" || res.Aside != "" || res.Scanner != "" || len(res.Platforms) > 0 || res.DetectSecretsBaseline || res.Undecided || len(res.Labels) > 0 || len(res.Objects) > 0 ||
			res.Module != nil || res.PrivilegeDrop != nil || res.BaseUser != nil || len(res.CWE) > 0 || res.Converter != nil || res.WriteAccess != nil {
			sr.Properties = &sarifProperties{
				Tool: tool, Control: res.Control, Priority: res.Priority, Component: res.Component, Detail: res.Detail,
				Title:    title,
				Exposure: res.Exposure, Criticality: res.Criticality, Labels: res.Labels,
				Fingerprint:       res.Fingerprint(),
				UpgradePolicy:     res.UpgradePolicy,
				UpgradePolicyFrom: res.UpgradePolicyFrom,
				Escalation:        res.Escalation,
				Exploited:         res.Exploited,
				DistroStatement:   res.DistroStatement,
				CVELookup:         res.CVELookup,
				Rating:            res.Rating,
				DistroRating:      res.DistroRating,
				PriorityFloor:     res.PriorityFloor,
				PriorityCap:       res.PriorityCap,
				SeverityFloor:     res.SeverityFloor,
				Repository:        res.Repository, Package: res.Package, Module: res.Module,
				Image: res.Image, OperatingSystem: res.OperatingSystem, Layer: res.Layer,
				Reachability:          res.Reachability,
				Shipped:               res.Shipped,
				PrivilegeDrop:         res.PrivilegeDrop,
				BaseUser:              res.BaseUser,
				Correlation:           res.Correlation,
				OSEndOfLife:           res.OSEndOfLife,
				ProviderOperated:      res.ProviderOperated,
				BuiltUpstream:         res.BuiltUpstream,
				Historical:            res.Historical,
				NonShipping:           res.NonShipping,
				Aside:                 res.Aside,
				Scanner:               res.Scanner,
				Platforms:             res.Platforms,
				DetectSecretsBaseline: res.DetectSecretsBaseline,
				Undecided:             res.Undecided,
				Objects:               res.Objects,
				CWE:                   res.CWE,
				Converter:             res.Converter,
				WriteAccess:           res.WriteAccess,
			}
			if res.HasScore {
				sr.Properties.SecuritySeverity = strconv.FormatFloat(res.Score, 'f', -1, 64)
			}
		}
		run.Results = append(run.Results, sr)
	}
	// The rules of the checks left for a person too, which are not results: what a check asks is
	// what the person reviewing it needs, and `draugr explain` reads it from here.
	for _, u := range r.UnsettledChecks {
		if u.RuleID == "" {
			continue
		}
		if ruleScanners[u.RuleID] == nil {
			ruleScanners[u.RuleID] = map[string]bool{}
			ruleOrder = append(ruleOrder, u.RuleID)
		}
		if u.Scanner != "" {
			ruleScanners[u.RuleID][u.Scanner] = true
		}
	}
	// Emit one rule per ruleId, tagged with its originating scanner(s). GitHub matches a
	// result to its rule by ruleId and shows the rule's tags on the alert.
	taxonomies := newTaxonomyIndex()
	for _, id := range ruleOrder {
		scanners := make([]string, 0, len(ruleScanners[id]))
		for s := range ruleScanners[id] {
			scanners = append(scanners, s)
		}
		sort.Strings(scanners)
		tags := make([]string, 0, len(scanners))
		for _, s := range scanners {
			tags = append(tags, "scanner:"+s)
		}
		rule := r.Rules[id]
		out := sarifRule{ID: id, HelpURI: r.HelpURI(id)}
		if !opts.Compact {
			out.Name = ruleName(rule)
			out.ShortDescription = message(clampDescription(rule.ShortDescription))
			out.FullDescription = message(clampDescription(rule.FullDescription))
			out.Help = message(rule.Help)
		}
		if len(tags) > 0 {
			out.Properties = &sarifProperties{Tags: tags}
		}
		out.Relationships = taxonomies.relate(rule.Taxa)
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, out)
	}
	run.Taxonomies = taxonomies.emit()
	log := sarifLog{Schema: schemaURL, Version: Version, Runs: []sarifRun{run}}
	if opts.Compact {
		return json.Marshal(log)
	}
	return json.MarshalIndent(log, "", "  ")
}

// sarifMessageOf is what a result's message.text says, and the title it stands in for, if any.
//
// A finding whose message is only its rule's title, Trivy's `Privileged` for KSV-0017, carries the
// sentence about this occurrence as its detail: "Container 'api' of Pod 'demo-api' should set
// 'securityContext.privileged' to false". A SARIF viewer, an editor and GitHub code scanning all print
// the rule's title beside each finding already, and show message.text as what is wrong at the line, so
// the sentence is written there and the title goes to properties.title. Inside Draugr the message stays
// the title: the fingerprint hashes it, and an action groups and is titled by it, so writing the
// sentence changes no finding's identity.
func sarifMessageOf(res Result, rule Rule) (text, title string) {
	if res.Detail == "" || res.Detail == res.Message || rule.ShortDescription == "" || res.Message != rule.ShortDescription {
		return res.Message, ""
	}
	return res.Detail, res.Message
}

// trivyMisconfigurationName is the name Trivy gives every one of its configuration rules.
const trivyMisconfigurationName = "Misconfiguration"

// ruleName is the name a rule is written under. A SARIF viewer prints it beside the rule's id above
// the rule's findings, so a name every configuration rule shares says nothing there, and the rule's
// title, `Privileged`, says what it is about.
func ruleName(rule Rule) string {
	if rule.Name == trivyMisconfigurationName && rule.ShortDescription != "" {
		return rule.ShortDescription
	}
	return rule.Name
}

// uriBaseID names the root Draugr's relative paths are relative to. Scanners run against a
// checkout, and finding paths are rewritten repo-relative so they stay stable across runs; this
// tells a consumer what to join them onto. "%SRCROOT%" is the conventional spelling, and the one
// GitHub's own documentation uses.
const uriBaseID = "%SRCROOT%"

// originalURIBaseIDs describes the base without claiming a concrete path. Draugr scans a throwaway
// checkout, so the directory it used is meaningless to whoever reads the report later, the
// consumer's own workspace root is the right base, and only the consumer knows it.
func originalURIBaseIDs() map[string]sarifArtifact {
	return map[string]sarifArtifact{
		uriBaseID: {Description: message("The root of the scanned source tree.")},
	}
}

// isRelativeURI reports whether uri is a path that needs a base to resolve against, as opposed
// to something that already identifies its subject on its own.
//
// The test is deliberately blunt: a relative path, and no colon anywhere. A colon is what
// separates the things that aren't source paths, a scheme ("https:", "pkg:"), an image tag
// ("library/alpine:3.18"), a Windows drive. Source paths that contain one are rare, and the cost
// of missing one is only that we don't declare a base for it, which is where we started.
func isRelativeURI(uri string) bool {
	return !strings.HasPrefix(uri, "/") && !strings.Contains(uri, ":")
}

// descriptionLimit is GitHub code scanning's documented cap on rule description length. Longer
// text is the scanner's, not ours, so we clip rather than drop it.
const descriptionLimit = 1024

func clampDescription(s string) string {
	if len(s) <= descriptionLimit {
		return s
	}
	// Cut on a rune boundary. A description is arbitrary scanner text and may be non-ASCII.
	const ellipsis = "…"
	cut := descriptionLimit - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut]) + ellipsis
}

// parseSecuritySeverity reads the numeric "security-severity" score (a string per SARIF)
// from a property bag, reporting whether a valid score was present.
func parseSecuritySeverity(p *sarifProperties) (float64, bool) {
	if p == nil || p.SecuritySeverity == "" {
		return 0, false
	}
	score, err := strconv.ParseFloat(p.SecuritySeverity, 64)
	if err != nil {
		return 0, false
	}
	return score, true
}

// readSuppression turns a SARIF suppression into the decision it records, or nil.
//
// Kept rather than dropped, and that is the whole of this. A suppressed finding discarded at parse
// is indistinguishable from a finding nobody ever made, which is the one thing the suppression
// model exists to prevent. And the discard is invisible, because the report that results looks
// exactly like a clean one. Downstream already treats a suppressed result as evidence rather than
// as a count: it stays out of Counts, out of the verdict, and appears in the report marked. So
// keeping it costs nothing and carries the record it would otherwise throw away.
//
// Draugr writes its own suppressions with a property bag naming where the decision is written and
// when it lapses. A scanner's carries none of that, because there was no decision to record. Somebody wrote a
// comment in the file. That is a real distinction and it survives here as Origin: a `nosem` is
// acceptance by whoever was editing, which is not the same as a rule somebody reviewed.
func readSuppression(sups []sarifSuppression) *Suppression {
	if len(sups) == 0 {
		return nil
	}
	// Set aside only where every entry stands, as for another tool's file: a rejected or underReview
	// entry is a request the team declined or has not decided.
	for _, s := range sups {
		if !suppressionStands(s.Status) {
			return nil
		}
	}
	first := sups[0]
	sup := &Suppression{Kind: first.Kind, Justification: first.Justification, Origin: scannersOwn(first.Kind)}
	if p := first.Properties; p != nil {
		sup.Expires = p.Expires
		sup.Author, sup.Asserted, sup.Source, sup.Line = p.Author, p.Asserted, p.Source, p.Line
		sup.StatementID, sup.Digest, sup.EveryVersion = p.StatementID, p.Digest, p.EveryVersion
		sup.VEXStatus, sup.VEXJustification, sup.Service = p.VEXStatus, p.VEXJustification, p.Service
		if p.Origin != "" {
			// Draugr's own, read back as what it was written as.
			sup.Origin = p.Origin
		} else if p.UnverifiedAcceptedBy != "" || p.AcceptedBy != "" {
			// A decision with a name on it and no origin recorded: a descriptor rule from a Draugr
			// that predates imported claims, which is what an empty Origin means.
			sup.Origin = OriginSaga
		}
	}
	return sup
}

// scannersOwn says which of the scanner's two a suppression is, from what the scanner said.
//
// `kind` is required by SARIF and carries exactly this distinction, so nothing is inferred: a
// directive in the file the scanner read is `inSource`, and anything the scanner applied from
// outside that file is `external`. A report that omits the required field is read as the scanner's
// configuration, which is the claim that asserts less: the other one would put the decision on a
// line of somebody's file and name that line.
func scannersOwn(kind string) string {
	if kind == "inSource" {
		return OriginTool
	}
	return OriginScanner
}

// ErrNotSARIF is returned by FromSARIF for a document it cannot read as a SARIF log: not JSON, or a
// JSON document with neither of the two members every SARIF log carries, "version" and "runs".
//
// Any JSON object unmarshals into a SARIF log without error and with no results, so without the
// second check a file that is not SARIF at all reads as a scan that found nothing, and every
// consumer reports that: a diff with nothing new, a summary with nothing to fix.
var ErrNotSARIF = errors.New("not a SARIF log")

// draugrSummary holds the members only Draugr's report.json has, so that FromSARIF can name the
// file a reader most likely meant when they hand it that one.
type draugrSummary struct {
	Draugr  json.RawMessage `json:"draugr"`
	Verdict json.RawMessage `json:"verdict"`
}

// FromSARIF parses standard SARIF 2.1.0 JSON into a Report, flattening all runs and
// setting each result's Tool from its run's driver name. A document that is not a SARIF log
// returns ErrNotSARIF.
func FromSARIF(data []byte) (Report, error) {
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return Report{}, fmt.Errorf("%w: %w", ErrNotSARIF, err)
	}
	if log.Version == "" && log.Runs == nil {
		var summary draugrSummary
		if json.Unmarshal(data, &summary) == nil && summary.Draugr != nil && summary.Verdict != nil {
			return Report{}, fmt.Errorf("%w: this is Draugr's report.json, which holds the verdict; "+
				"the findings are in results.sarif in the same directory", ErrNotSARIF)
		}
		return Report{}, fmt.Errorf(`%w: it has neither a "version" nor a "runs" member`, ErrNotSARIF)
	}
	var out Report
	for i, run := range log.Runs {
		rr := out.readRun(i, run)
		for _, sr := range run.Results {
			out.Results = append(out.Results, rr.result(sr))
		}
	}
	return out, nil
}

// runReader converts one run's results, holding what each result inherits from its run: the
// driver's name and, by rule, a level, a score and a one-line summary.
type runReader struct {
	driver      string
	ruleLevel   map[string]Level
	ruleScore   map[string]float64
	ruleSummary map[string]string
}

// readRun adds what run i says about itself, apart from its results, to r, and returns the
// reader for its results.
func (r *Report) readRun(i int, run sarifRun) runReader {
	if i == 0 {
		r.Tool = run.Tool.Driver.Name
		r.ToolVersion = run.Tool.Driver.Version
		if run.AutomationDetails != nil {
			r.AutomationID = run.AutomationDetails.ID
		}
	}
	// The run's own account of itself, read back rather than dropped. A consumer that reloads a
	// report, `draugr diff`, most of all. Has to be able to tell a scan of everything from a scan of
	// part of it, and the results alone never say which it was.
	r.Provenance = append(r.Provenance, provenanceFrom(run.Properties)...)
	// And the rest of the run's account: which controls it settled, and which exploitability
	// datasets it had loaded. Both exist to separate "looked and found nothing" from "never
	// looked", and a read that drops them turns every reloaded report into the second.
	r.addDecided(decidedFrom(run.Properties))
	r.addConsulted(consultedFrom(run.Properties))
	if run.Properties != nil {
		r.UnsettledChecks = append(r.UnsettledChecks, run.Properties.UnsettledChecks...)
	}
	// What could not run is the other half of what was read: a control absent from the results may
	// have found nothing or never started, and only this says which.
	r.ScanErrors = scanErrorsOf(run.Invocations, r.ScanErrors)
	r.UnreadBy = unreadByOf(run.Invocations, r.UnreadBy)
	// SARIF lets a result omit its level and inherit it from the rule's
	// defaultConfiguration. Some tools (e.g. Semgrep) rely on this. Index the rules so
	// we can resolve a result's severity from its ruleId.
	ruleLevel := make(map[string]Level, len(run.Tool.Driver.Rules))
	// Rules also carry a numeric "security-severity" (CVSS-style) that results inherit
	// by ruleId, the way many tools (e.g. Trivy) express severity.
	ruleScore := make(map[string]float64, len(run.Tool.Driver.Rules))
	// And a one-line summary, used to rescue results whose message is a field dump
	// rather than a sentence. See readableMessage.
	ruleSummary := make(map[string]string, len(run.Tool.Driver.Rules))
	for _, rule := range run.Tool.Driver.Rules {
		if rule.DefaultConfiguration != nil && rule.DefaultConfiguration.Level != "" {
			ruleLevel[rule.ID] = Level(rule.DefaultConfiguration.Level)
		}
		if score, ok := parseSecuritySeverity(rule.Properties); ok {
			ruleScore[rule.ID] = score
		}
		if sum := rule.ShortDescription.text(); sum != "" {
			ruleSummary[rule.ID] = sum
		}
		// Keep what the scanner said about the rule. It's the only description of a finding that isn't
		// specific to one occurrence of it, and every downstream reader, terminal, editor, pull
		// request. Is better off for having it.
		r.addRule(rule.ID, Rule{
			Name:             rule.Name,
			ShortDescription: rule.ShortDescription.text(),
			FullDescription:  rule.FullDescription.text(),
			Help:             rule.Help.text(),
			HelpURI:          rule.HelpURI,
		})
	}
	return runReader{driver: run.Tool.Driver.Name, ruleLevel: ruleLevel, ruleScore: ruleScore, ruleSummary: ruleSummary}
}

// result converts one result of the run.
func (rr runReader) result(sr sarifResult) Result {
	level := Level(sr.Level)
	if level == "" {
		// Resolution order per SARIF 2.1.0: the result's own level, then its rule's
		// defaultConfiguration.level, then "warning". Some tools (e.g. Gitleaks) omit
		// it entirely and fall through to the default.
		if rl, ok := rr.ruleLevel[sr.RuleID]; ok {
			level = rl
		} else {
			level = LevelWarning
		}
	}
	// Prefer the per-result originating tool (properties.tool, written when Draugr
	// emits a single "Draugr" run) over the run's driver name, so round-tripping
	// Draugr's own SARIF preserves each finding's scanner.
	tool := rr.driver
	if sr.Properties != nil && sr.Properties.Tool != "" {
		tool = sr.Properties.Tool
	}
	res := Result{
		Tool:    tool,
		RuleID:  sr.RuleID,
		Level:   level,
		Message: readableMessage(sr.Message.Text, rr.ruleSummary[sr.RuleID]),
		Detail:  occurrenceLine(sr.Message.Text),
		// Read back, so a report Draugr wrote and then re-read carries the same identity
		// it left with. A field that survives writing but not reading is one that silently
		// disappears the first time anything round-trips a report.
		PartialFingerprints: sr.PartialFingerprints,
	}
	if len(sr.Locations) > 0 {
		res.Location.URI = sr.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if region := sr.Locations[0].PhysicalLocation.Region; region != nil {
			res.Location.StartLine = region.StartLine
			if region.EndLine > region.StartLine {
				res.Location.EndLine = region.EndLine
			}
		}
	}
	// A numeric score on the result overrides the rule's; otherwise inherit it.
	if score, ok := parseSecuritySeverity(sr.Properties); ok {
		res.Score, res.HasScore = score, true
	} else if score, ok := rr.ruleScore[sr.RuleID]; ok {
		res.Score, res.HasScore = score, true
	}
	if sr.Properties != nil {
		res.Priority = sr.Properties.Priority
		if sr.Properties.Detail != "" {
			res.Detail = sr.Properties.Detail
		}
		// The rule's title, where message.text carried the finding's sentence, is the message the
		// finding had before it was written: its identity, its row and its action are built on it.
		if sr.Properties.Title != "" {
			if res.Detail == "" {
				res.Detail = sr.Message.Text
			}
			res.Message = sr.Properties.Title
		}
		// Read back, not only written. Both are part of Fingerprint, and a report is written and
		// re-read by `draugr diff` on every pull request, so dropping them here made two components
		// sharing a repository, or two repositories in one component, collapse into a single finding
		// at exactly the moment it mattered.
		res.Control = sr.Properties.Control
		res.Component = sr.Properties.Component
		res.Exposure = sr.Properties.Exposure
		res.Criticality = sr.Properties.Criticality
		res.UpgradePolicy = sr.Properties.UpgradePolicy
		res.UpgradePolicyFrom = sr.Properties.UpgradePolicyFrom
		res.Labels = sr.Properties.Labels
		res.Repository = sr.Properties.Repository
		res.Image = sr.Properties.Image
		res.OperatingSystem = sr.Properties.OperatingSystem
		res.Layer = sr.Properties.Layer
		res.OSEndOfLife = sr.Properties.OSEndOfLife
		res.ProviderOperated = sr.Properties.ProviderOperated
		res.BuiltUpstream = sr.Properties.BuiltUpstream || sr.Properties.ImageBuiltUpstream
		res.Historical = sr.Properties.Historical
		res.NonShipping = sr.Properties.NonShipping
		res.Aside = sr.Properties.Aside
		res.Scanner = sr.Properties.Scanner
		res.Platforms = sr.Properties.Platforms
		res.DetectSecretsBaseline = sr.Properties.DetectSecretsBaseline
		res.Undecided = sr.Properties.Undecided
		res.Objects = sr.Properties.Objects
		res.Package = sr.Properties.Package
		res.Module = sr.Properties.Module
		res.PrivilegeDrop = sr.Properties.PrivilegeDrop
		res.BaseUser = sr.Properties.BaseUser
		res.Reachability = sr.Properties.Reachability
		res.Shipped = sr.Properties.Shipped
		res.Correlation = sr.Properties.Correlation
		res.Escalation = sr.Properties.Escalation
		res.Exploited = sr.Properties.Exploited
		res.DistroStatement = sr.Properties.DistroStatement
		res.CVELookup = sr.Properties.CVELookup
		res.Rating = sr.Properties.Rating
		res.DistroRating = sr.Properties.DistroRating
		res.PriorityFloor = sr.Properties.PriorityFloor
		res.PriorityCap = sr.Properties.PriorityCap
		res.SeverityFloor = sr.Properties.SeverityFloor
		res.CWE = sr.Properties.CWE
		res.Converter = sr.Properties.Converter
		res.WriteAccess = sr.Properties.WriteAccess
	}
	res.Suppression = readSuppression(sr.Suppressions)
	return res
}

// fieldDump matches the opening of a message that is a list of fields rather than a sentence,
// "Package: Flask", "Artifact: app/Dockerfile". Trivy writes its finding messages this way.
var fieldDump = regexp.MustCompile(`^[A-Z][A-Za-z ]{0,30}:[ \t]`)

// readableMessage picks the text a reader can act on, given the rule's one-line summary.
//
// Most scanners write a sentence. Trivy writes a multi-line field dump, artifact, package,
// installed version, severity, fixed version, link. Every consumer suffers for it differently: a
// terminal has those fields in its own columns already and clamps the line before reaching the
// part that says what is wrong, and an editor's Problems panel shows the *first* line, so a
// manifest with fourteen findings becomes fourteen rows reading "Artifact: deploy/pod.yaml". The
// advisory title lives in the rule's shortDescription instead: "python-flask: Denial of Service
// via crafted JSON file".
//
// Applied here, at the point a tool's SARIF becomes Draugr's model, so every downstream reader
// gets it, the terminal, the SARIF handed to an editor, code-scanning annotations, and MCP
// clients. Nothing is lost by preferring the summary: the scanner's own detail survives on the
// rule as FullDescription and Help, which is what a viewer shows beside a selected finding.
//
// Detected structurally rather than by scanner name, so any tool that dumps fields gets the
// same treatment: several lines, the first of which opens "Word: ". A message that is already
// prose is left alone, which matters because some scanners publish a shortDescription that only
// restates the rule id.
func readableMessage(msg, summary string) string {
	if summary == "" {
		return msg
	}
	if !strings.Contains(msg, "\n") || !fieldDump.MatchString(msg) {
		return msg
	}
	return summary
}

// occurrenceLine is the Message: line of a field dump, the one field saying what is wrong with this
// occurrence rather than the rule: "Container 'api' of Pod 'demo-api' should set
// 'securityContext.privileged' to false", where the rule's title is "Privileged". A dump with no such
// line, as Trivy writes for a vulnerability, has nothing to add to the title.
func occurrenceLine(msg string) string {
	if !strings.Contains(msg, "\n") || !fieldDump.MatchString(msg) {
		return ""
	}
	for _, line := range strings.Split(msg, "\n") {
		if rest, ok := strings.CutPrefix(line, "Message: "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// taxonomyIndex collects the classification schemes a report references and assigns each taxon
// the stable index SARIF relationships address it by.
//
// Built while writing rather than declared up front: only the taxa actually referenced belong in
// the output, and a run that mentions none should not carry an empty taxonomies array.
type taxonomyIndex struct {
	order  []string // taxonomy names, in first-seen order
	byName map[string]*taxonomyEntry
}

type taxonomyEntry struct {
	index   int
	version string
	ids     []string       // taxon ids, in first-seen order
	byID    map[string]int // id → index within this taxonomy
	taxa    []sarifTaxon
}

func newTaxonomyIndex() *taxonomyIndex {
	return &taxonomyIndex{byName: map[string]*taxonomyEntry{}}
}

// relate records each taxon and returns the relationships pointing at them.
func (t *taxonomyIndex) relate(taxa []Taxon) []sarifRelationship {
	if len(taxa) == 0 {
		return nil
	}
	out := make([]sarifRelationship, 0, len(taxa))
	for _, tx := range taxa {
		if tx.Taxonomy == "" || tx.ID == "" {
			continue // a half-declared taxon says nothing and would produce a dangling reference
		}
		entry, ok := t.byName[tx.Taxonomy]
		if !ok {
			entry = &taxonomyEntry{index: len(t.order), version: tx.Version, byID: map[string]int{}}
			t.byName[tx.Taxonomy] = entry
			t.order = append(t.order, tx.Taxonomy)
		}
		idx, seen := entry.byID[tx.ID]
		if !seen {
			idx = len(entry.taxa)
			entry.byID[tx.ID] = idx
			entry.ids = append(entry.ids, tx.ID)
			entry.taxa = append(entry.taxa, sarifTaxon{ID: tx.ID, Name: tx.Name})
		}
		out = append(out, sarifRelationship{
			Target: sarifReportingDescriptorRef{
				ID:            tx.ID,
				Index:         idx,
				ToolComponent: sarifToolRef{Name: tx.Taxonomy, Index: entry.index},
			},
			// "superset": the taxon covers this rule and more. SARIF's vocabulary for "this rule
			// is one implementation of that classification", which is exactly the relationship
			// between a scanner's check and the benchmark control it implements.
			Kinds: []string{"superset"},
		})
	}
	return out
}

// emit renders the collected schemes, or nil when nothing referenced any.
func (t *taxonomyIndex) emit() []sarifTaxonomy {
	if len(t.order) == 0 {
		return nil
	}
	out := make([]sarifTaxonomy, 0, len(t.order))
	for _, name := range t.order {
		e := t.byName[name]
		out = append(out, sarifTaxonomy{
			Name:    name,
			Version: e.version,
			Taxa:    e.taxa,
			// Not comprehensive: these are the taxa this run happened to reference, not the whole
			// benchmark. Claiming otherwise would tell a consumer that anything absent is not in
			// the standard.
			IsComprehensive: false,
		})
	}
	return out
}

// provenanceFrom reads a run's property bag back into the provenance entries that wrote it.
// decidedFrom reads the classifications a run settled back out of the property bag.
func decidedFrom(props *sarifRunProperties) []Taxon {
	if props == nil {
		return nil
	}
	out := make([]Taxon, 0, len(props.Decided))
	for _, d := range props.Decided {
		out = append(out, Taxon{Taxonomy: d.Taxonomy, ID: d.ID, Version: d.Version})
	}
	return out
}

// consultedFrom reads the exploitability datasets a run had loaded back out of the property bag.
func consultedFrom(props *sarifRunProperties) []Consulted {
	if props == nil {
		return nil
	}
	return props.Consulted
}

func provenanceFrom(props *sarifRunProperties) []Provenance {
	if props == nil {
		return nil
	}
	out := make([]Provenance, 0, len(props.Provenance))
	for _, sp := range props.Provenance {
		p := Provenance{Tool: sp.Tool, Version: sp.Version, Component: sp.Component}
		// Sorted, because the bag is a JSON object and object key order is not something a
		// consumer may rely on. Reading it back in map order would make two loads of one file
		// differ, which is the opposite of what an artifact offered as evidence is for.
		for _, k := range slices.Sorted(maps.Keys(sp.Fields)) {
			p.Fields = append(p.Fields, Field{Key: k, Value: sp.Fields[k]})
		}
		for _, k := range slices.Sorted(maps.Keys(sp.Detail)) {
			p.Detail = append(p.Detail, Field{Key: k, Value: sp.Detail[k]})
		}
		out = append(out, p)
	}
	return out
}
