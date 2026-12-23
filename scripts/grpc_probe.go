// grpc_probe exercises Check and StreamedListObjects with one token from stdin.
// It prints only statuses and decisions, never the token.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type input struct {
	Address string `json:"address"`
	Store string `json:"store"`
	Model string `json:"model"`
	Token string `json:"token"`
}

type outcome struct {
	Code string `json:"code"`
	Message string `json:"message,omitempty"`
	Allowed *bool `json:"allowed,omitempty"`
	Objects []string `json:"objects,omitempty"`
}

func fromError(err error) outcome {
	if err == nil {
		return outcome{Code: "OK"}
	}
	st := status.Convert(err)
	return outcome{Code: st.Code().String(), Message: st.Message()}
}

func main() {
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if in.Token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+in.Token)
	}
	conn, err := grpc.NewClient(in.Address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close()
	client := openfgav1.NewOpenFGAServiceClient(conn)
	check, err := client.Check(ctx, &openfgav1.CheckRequest{
		StoreId: in.Store, AuthorizationModelId: in.Model,
		TupleKey: &openfgav1.CheckRequestTupleKey{User: "user:alice", Relation: "viewer", Object: "document:d1"},
	})
	checkOutcome := fromError(err)
	if err == nil {
		allowed := check.GetAllowed()
		checkOutcome.Allowed = &allowed
	}
	streamOutcome := outcome{Code: "OK", Objects: []string{}}
	stream, err := client.StreamedListObjects(ctx, &openfgav1.StreamedListObjectsRequest{
		StoreId: in.Store, AuthorizationModelId: in.Model,
		Type: "document", Relation: "viewer", User: "user:alice",
	})
	if err != nil {
		streamOutcome = fromError(err)
	} else {
		for {
			resp, recvErr := stream.Recv()
			if recvErr == io.EOF {
				break
			}
			if recvErr != nil {
				streamOutcome = fromError(recvErr)
				break
			}
			streamOutcome.Objects = append(streamOutcome.Objects, resp.GetObject())
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]outcome{
		"check": checkOutcome, "stream": streamOutcome,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
