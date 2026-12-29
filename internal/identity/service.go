// Package identity serves the ID ledger over gRPC.
package identity

import (
	"context"
	"errors"
	"log"
	"regexp"

	pb "github.com/subunidades/pq-id/api/identity/v1"
	"github.com/subunidades/pq-id/internal/ledger"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var validID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Service implements the Identity gRPC service.
type Service struct {
	pb.UnimplementedIdentityServer
	Ledger *ledger.Ledger
}

// Issue records a new ID.
func (s *Service) Issue(_ context.Context, q *pb.IdRequest) (*pb.IdReply, error) {
	return s.change(ledger.Issue, q.Id)
}

// Revoke permanently disables an ID.
func (s *Service) Revoke(_ context.Context, q *pb.IdRequest) (*pb.IdReply, error) {
	return s.change(ledger.Revoke, q.Id)
}

// Status reports whether an ID is active.
func (s *Service) Status(_ context.Context, q *pb.IdRequest) (*pb.IdReply, error) {
	if !validID.MatchString(q.Id) {
		return nil, status.Error(codes.InvalidArgument, "invalid ID")
	}
	return &pb.IdReply{Id: q.Id, Active: s.Ledger.Active(q.Id)}, nil
}

func (s *Service) change(action, id string) (*pb.IdReply, error) {
	if !validID.MatchString(id) {
		return nil, status.Error(codes.InvalidArgument, "invalid ID")
	}
	err := s.Ledger.Append(action, id)
	if errors.Is(err, ledger.ErrRejected) {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	if err != nil {
		log.Printf("ledger: %v", err)
		return nil, status.Error(codes.Internal, "could not record the change")
	}
	return &pb.IdReply{Id: id, Active: action == ledger.Issue}, nil
}
