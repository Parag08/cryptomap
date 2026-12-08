package aws

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

const policyFile = "../../../deploy/aws/readonly-policy.json"

// iamPrefix maps the client interfaces of clients.go to the IAM service
// prefix of their actions. "" means the calls need no permission in the
// scanned account's policy.
var iamPrefix = map[string]string{
	"STSAPI":          "", // sts:GetCallerIdentity is always allowed
	"EC2API":          "ec2",
	"KMSAPI":          "kms",
	"ACMAPI":          "acm",
	"ELBv2API":        "elasticloadbalancing",
	"CloudFrontAPI":   "cloudfront",
	"IAMAPI":          "iam",
	"APIGatewayAPI":   "apigateway",
	"APIGatewayV2API": "apigateway",
}

// apiCalls reads the AWS calls the connector can make from the source: the
// methods of the client interfaces in clients.go.
func apiCalls(t *testing.T) map[string][]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "clients.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string][]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok {
			return true
		}
		iface, ok := spec.Type.(*ast.InterfaceType)
		if !ok || !strings.HasSuffix(spec.Name.Name, "API") {
			return true
		}
		for _, m := range iface.Methods.List {
			for _, name := range m.Names {
				calls[spec.Name.Name] = append(calls[spec.Name.Name], name.Name)
			}
		}
		return true
	})
	return calls
}

// TestPolicyMatchesCalls keeps deploy/aws/readonly-policy.json and the code in
// step: the policy grants every call the connector makes, and nothing else.
func TestPolicyMatchesCalls(t *testing.T) {
	calls := apiCalls(t)
	if len(calls) != len(iamPrefix) {
		t.Fatalf("clients.go has interfaces %v; iamPrefix knows %d", calls, len(iamPrefix))
	}
	var needed []string
	for iface, methods := range calls {
		prefix, ok := iamPrefix[iface]
		if !ok {
			t.Fatalf("no IAM prefix for %s", iface)
		}
		for _, m := range methods {
			// The connector is read-only: every call lists, describes or gets.
			if !strings.HasPrefix(m, "List") && !strings.HasPrefix(m, "Describe") && !strings.HasPrefix(m, "Get") {
				t.Errorf("%s.%s is not a read call", iface, m)
			}
			switch prefix {
			case "":
			case "apigateway": // API Gateway's actions are HTTP verbs on resource paths
				needed = append(needed, "apigateway:GET")
			default:
				needed = append(needed, prefix+":"+m)
			}
		}
	}
	slices.Sort(needed)
	needed = slices.Compact(needed)

	body, err := os.ReadFile(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Version   string
		Statement []struct {
			Effect   string
			Action   any
			Resource any
		}
	}
	if err := json.Unmarshal(body, &policy); err != nil {
		t.Fatal(err)
	}
	var granted []string
	for _, st := range policy.Statement {
		if st.Effect != "Allow" {
			t.Errorf("statement with effect %q", st.Effect)
		}
		switch a := st.Action.(type) {
		case string:
			granted = append(granted, a)
			// apigateway:GET on "*" would read every API definition. IAM
			// takes no wildcard in the partition.
			if a == "apigateway:GET" && st.Resource != "arn:aws:apigateway:*::/domainnames" {
				t.Errorf("apigateway:GET on %v, want the domain names only", st.Resource)
			}
		case []any:
			for _, v := range a {
				granted = append(granted, v.(string))
			}
		}
	}
	for _, a := range granted {
		if strings.Contains(a, "*") {
			t.Errorf("wildcard action %s", a)
		}
	}
	slices.Sort(granted)
	if !slices.Equal(granted, needed) {
		t.Errorf("deploy/aws/readonly-policy.json is out of step with clients.go\n granted: %v\n  needed: %v", granted, needed)
	}
	if policy.Version != "2012-10-17" {
		t.Errorf("policy version %q", policy.Version)
	}
}
