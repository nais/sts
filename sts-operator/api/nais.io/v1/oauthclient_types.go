package nais_io_v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &OAuthClient{}, &OAuthClientList{})
		return nil
	})
}

// +genclient
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="Created",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:printcolumn:name="Client ID",type="string",JSONPath=".status.clientID",priority=1
// +kubebuilder:printcolumn:name="ConfigMap",type="string",JSONPath=".spec.configMapName",priority=1
// +kubebuilder:printcolumn:name="Impersonators",type="integer",JSONPath=".status.impersonation.subjectCount",priority=1
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

// OAuthClient represents an OAuth2 client registered with STS.
type OAuthClient struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   OAuthClientSpec   `json:"spec"`
	Status OAuthClientStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OAuthClientList contains a list of OAuthClient.
type OAuthClientList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OAuthClient `json:"items"`
}

type OAuthClientSpec struct {
	// ConfigMapName is the immutable name of the application ConfigMap in this namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="configMapName is immutable"
	ConfigMapName string `json:"configMapName"`

	// +optional
	AuthorizationPolicy AuthorizationPolicy `json:"authorizationPolicy,omitzero"`
}

// AuthorizationPolicy controls which clients may get tokens with this client as audience.
// If omitted, no client may get such tokens.
type AuthorizationPolicy struct {
	// AllowAll allows every registered client to get tokens. This rule adds no roles; to give a
	// client roles, list that client under clients and set its roles.
	// +optional
	AllowAll bool `json:"allowAll,omitempty"`

	// Namespaces groups rules by namespace.
	// +listType=map
	// +listMapKey=name
	// +optional
	Namespaces []NamespacePolicy `json:"namespaces,omitempty"`
}

// +kubebuilder:validation:AtLeastOneOf=allowAll;clients
type NamespacePolicy struct {
	// Name is the clients' namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// AllowAll allows every client in the namespace to get tokens. This rule adds no roles; to give
	// a client roles, list that client under clients and set its roles.
	// +optional
	AllowAll bool `json:"allowAll,omitempty"`
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +optional
	Clients []ClientPolicy `json:"clients,omitempty"`
}

type ClientPolicy struct {
	// Name is the client's name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// Roles are added to tokens issued to the consumer for this client.
	// +listType=set
	// +optional
	Roles []Role `json:"roles,omitempty"`
}

// +kubebuilder:validation:MaxLength=255
// +kubebuilder:validation:Pattern=`^[a-z](?:[a-z0-9_./-]*[a-z0-9])?$`
type Role = string

const ConditionReady = "Ready"

const (
	ReasonSucceeded = "Succeeded"
	ReasonFailed    = "Failed"
)

// OAuthClientStatus defines the observed state of OAuthClient.
type OAuthClientStatus struct {
	// ClientID is the OAuth2 client ID most recently returned by STS.
	// +optional
	ClientID string `json:"clientID,omitempty"`
	// Impersonation summarizes the OAuthImpersonation included in the last
	// successful registration; unset when none was included.
	// +optional
	Impersonation *ImpersonationStatus `json:"impersonation,omitempty"`
	// Conditions describe the observed state. Ready reports the outcome of the
	// last reconciliation; it applies to the current spec only when its
	// observedGeneration matches metadata.generation.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ImpersonationStatus summarizes registered impersonators without exposing their subjects.
type ImpersonationStatus struct {
	// SubjectCount is the number of subjects allowed to impersonate the client.
	SubjectCount int `json:"subjectCount"`
}
