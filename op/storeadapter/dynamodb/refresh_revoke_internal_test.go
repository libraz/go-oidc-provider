package oidcdynamo

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// revokeUpdateAPI holds one refresh token and answers a revoking write by
// whether the node is consumed. It records the update expressions it
// accepted.
type revokeUpdateAPI struct {
	API
	consumed bool
	accepted []string
}

func (a *revokeUpdateAPI) UpdateItem(
	_ context.Context,
	in *dynamodb.UpdateItemInput,
	_ ...func(*dynamodb.Options),
) (*dynamodb.UpdateItemOutput, error) {
	if a.consumed && strings.Contains(aws.ToString(in.ConditionExpression), "#consumed = :zero") {
		return nil, &types.ConditionalCheckFailedException{}
	}
	a.accepted = append(a.accepted, aws.ToString(in.UpdateExpression))
	return &dynamodb.UpdateItemOutput{Attributes: map[string]types.AttributeValue{
		attrPK:       avS("pk"),
		attrChildren: &types.AttributeValueMemberSS{Value: []string{"child"}},
	}}, nil
}

// TestRefreshRevokeOne_RetiresANodeInOneWrite pins that an unconsumed node
// takes both stamps together. Split across two writes, a cascade that
// stopped between them would leave a revoked token Consume still redeems.
func TestRefreshRevokeOne_RetiresANodeInOneWrite(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		consumed bool
		want     string
	}{
		"unconsumed":       {consumed: false, want: "SET #consumed = :now, #revoked = :true"},
		"already consumed": {consumed: true, want: "SET #revoked = :true"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api := &revokeUpdateAPI{consumed: tc.consumed}
			rs := &refreshStore{parent: &Store{api: api, names: defaultNames("t_")}}
			children, err := rs.revokeOne(t.Context(), "pk", "", time.Unix(1_700_000_000, 0))
			if err != nil {
				t.Fatalf("revokeOne: %v", err)
			}
			if len(children) != 1 || children[0] != "child" {
				t.Fatalf("children = %v", children)
			}
			if len(api.accepted) != 1 || api.accepted[0] != tc.want {
				t.Fatalf("accepted writes = %q, want exactly %q", api.accepted, tc.want)
			}
		})
	}
}
