package aws

import (
	"errors"
	"fmt"
	"slices"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// kms emits one KMSKey per key of the region: its spec, usage and state.
// Key material is not readable through these calls.
func (s *scan) kms(region string) {
	api := s.clients.KMS(region)

	// Aliases come as one list for the region.
	aliases := map[string][]string{}
	in := &kms.ListAliasesInput{}
	for {
		out, err := api.ListAliases(s.ctx, in)
		if err != nil {
			// Keys are still worth reporting without their aliases.
			s.fail(SourceKMS, region, "", fmt.Errorf("list key aliases: %w", err))
			break
		}
		for _, a := range out.Aliases {
			if id := sdk.ToString(a.TargetKeyId); id != "" {
				aliases[id] = append(aliases[id], sdk.ToString(a.AliasName))
			}
		}
		if !out.Truncated || sdk.ToString(out.NextMarker) == "" {
			break
		}
		in.Marker = out.NextMarker
	}

	list := &kms.ListKeysInput{}
	for {
		out, err := api.ListKeys(s.ctx, list)
		if err != nil {
			s.fail(SourceKMS, region, "", fmt.Errorf("list keys: %w", err))
			return
		}
		for _, k := range out.Keys {
			if s.ctx.Err() != nil {
				return
			}
			s.kmsKey(api, region, sdk.ToString(k.KeyId), sdk.ToString(k.KeyArn), aliases[sdk.ToString(k.KeyId)])
		}
		if !out.Truncated || sdk.ToString(out.NextMarker) == "" {
			return
		}
		list.Marker = out.NextMarker
	}
}

func (s *scan) kmsKey(api KMSAPI, region, id, keyARN string, aliases []string) {
	out, err := api.DescribeKey(s.ctx, &kms.DescribeKeyInput{KeyId: sdk.String(id)})
	if err != nil || out.KeyMetadata == nil {
		s.fail(SourceKMS, region, keyARN, fmt.Errorf("describe key: %w", cmpErr(err, errors.New("no metadata returned"))))
		return
	}
	m := out.KeyMetadata
	slices.Sort(aliases)
	p := payload.KMSKey{
		ARN: keyARN, Region: region, KeySpec: string(m.KeySpec), KeyUsage: string(m.KeyUsage), State: string(m.KeyState),
		KeyManager: string(m.KeyManager), Origin: string(m.Origin), Aliases: orEmpty(aliases),
	}
	// Tags and rotation belong to customer keys; AWS refuses both on the
	// keys it manages for its services.
	if m.KeyManager == kmstypes.KeyManagerTypeCustomer {
		p.Owner = s.owner(s.kmsTags(api, region, id, keyARN))
		// Automatic rotation exists for symmetric keys with KMS's own
		// material, and only while the key is not pending deletion.
		if m.KeySpec == kmstypes.KeySpecSymmetricDefault && m.Origin == kmstypes.OriginTypeAwsKms &&
			(m.KeyState == kmstypes.KeyStateEnabled || m.KeyState == kmstypes.KeyStateDisabled) {
			rot, err := api.GetKeyRotationStatus(s.ctx, &kms.GetKeyRotationStatusInput{KeyId: sdk.String(id)})
			if err != nil {
				s.fail(SourceKMS, region, keyARN, fmt.Errorf("read key rotation: %w", err))
			} else {
				p.RotationEnabled = sdk.Bool(rot.KeyRotationEnabled)
			}
		}
	}
	s.observe(SourceKMS, model.ObsKMSKey, payload.KMSKeyVersion, keyARN, p)
}

func (s *scan) kmsTags(api KMSAPI, region, id, keyARN string) map[string]string {
	tags := map[string]string{}
	in := &kms.ListResourceTagsInput{KeyId: sdk.String(id)}
	for {
		out, err := api.ListResourceTags(s.ctx, in)
		if err != nil {
			s.fail(SourceKMS, region, keyARN, fmt.Errorf("list key tags: %w", err))
			return tags
		}
		for _, t := range out.Tags {
			tags[sdk.ToString(t.TagKey)] = sdk.ToString(t.TagValue)
		}
		if !out.Truncated || sdk.ToString(out.NextMarker) == "" {
			return tags
		}
		in.Marker = out.NextMarker
	}
}

// cmpErr returns err, or fallback when err is nil.
func cmpErr(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}
