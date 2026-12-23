package oidcdynamo_test

import (
	"testing"

	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"

	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
)

// TestNew_RefusesATypedNilClient pins that a nil *dynamodb.Client fails
// construction instead of panicking on the first request.
func TestNew_RefusesATypedNilClient(t *testing.T) {
	t.Parallel()
	var client *awsdynamodb.Client
	if _, err := oidcdynamo.New(client); err == nil {
		t.Fatal("New with a nil *dynamodb.Client: want an error, got nil")
	}
}
