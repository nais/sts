package controllers

import (
	"context"
	"fmt"

	stsv1 "github.com/nais/sts-operator/api/nais.io/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

// getImpersonation returns the OAuthImpersonation with the client's name, or nil
// if it does not exist or is being deleted.
func (r *OAuthClientReconciler) getImpersonation(ctx context.Context, key client.ObjectKey) (*stsv1.OAuthImpersonation, error) {
	var impersonation stsv1.OAuthImpersonation
	if err := r.Get(ctx, key, &impersonation); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if !impersonation.DeletionTimestamp.IsZero() {
		return nil, nil
	}
	return &impersonation, nil
}

// impersonationStatus summarizes the registered impersonation, or returns nil if none was registered.
func impersonationStatus(impersonation *stsv1.OAuthImpersonation) *stsv1.ImpersonationStatus {
	if impersonation == nil {
		return nil
	}
	return &stsv1.ImpersonationStatus{SubjectCount: len(impersonation.Spec.AllowedSubjects)}
}

// updateImpersonation makes the OAuthClient own the impersonation and copies
// the client's Ready condition to it.
func (r *OAuthClientReconciler) updateImpersonation(
	ctx context.Context,
	oauthClient *stsv1.OAuthClient,
	impersonation *stsv1.OAuthImpersonation,
	ready metav1.Condition,
) error {
	if impersonation == nil {
		return nil
	}
	if err := r.ensureImpersonationOwned(ctx, oauthClient, impersonation); err != nil {
		return err
	}
	return r.setImpersonationReady(ctx, impersonation, ready)
}

// ensureImpersonationOwned lets garbage collection delete the impersonation with its OAuthClient.
func (r *OAuthClientReconciler) ensureImpersonationOwned(
	ctx context.Context,
	oauthClient *stsv1.OAuthClient,
	impersonation *stsv1.OAuthImpersonation,
) error {
	owned, err := controllerutil.HasOwnerReference(impersonation.OwnerReferences, oauthClient, r.Scheme)
	if err != nil {
		return fmt.Errorf("checking owner reference: %w", err)
	}
	if owned {
		return nil
	}
	if err := controllerutil.SetOwnerReference(oauthClient, impersonation, r.Scheme); err != nil {
		return fmt.Errorf("setting owner reference: %w", err)
	}
	if err := r.Update(ctx, impersonation); err != nil {
		return fmt.Errorf("updating owner reference: %w", err)
	}
	return nil
}

// setImpersonationReady copies the client's Ready condition to the impersonation, skipping unchanged status.
func (r *OAuthClientReconciler) setImpersonationReady(
	ctx context.Context,
	impersonation *stsv1.OAuthImpersonation,
	ready metav1.Condition,
) error {
	ready.ObservedGeneration = impersonation.GetGeneration()
	if !meta.SetStatusCondition(&impersonation.Status.Conditions, ready) {
		return nil
	}
	if err := r.Status().Update(ctx, impersonation); err != nil {
		return fmt.Errorf("updating status: %w", err)
	}
	return nil
}
