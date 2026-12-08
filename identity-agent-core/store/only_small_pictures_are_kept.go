package store

import (
	"fmt"
	"log"

	"identity-agent-core/avatar"
)

// KeepOnlySmallPictures goes over the pictures an Identity Agent keeps, its
// own and its contacts', and leaves none that is not a picture by the rule
// (avatar.CheckDataURI): its own is replaced by a generated one, and a
// contact's is cleared, each with one line in the log. No picture over the
// rule's size is opened to find out. It is run when an Identity Agent starts
// and after a backup has been restored into it, so nothing kept from before
// the rule, or brought back from then, is shown or sent on.
func KeepOnlySmallPictures(s Store) error {
	if s == nil {
		return nil
	}
	profile, err := s.GetProfile()
	if err != nil {
		return fmt.Errorf("the profile could not be read to check its picture: %w", err)
	}
	if profile != nil && profile.Photo != "" {
		if why := avatar.CheckDataURI(profile.Photo); why != nil {
			generated, err := avatar.Generate()
			if err != nil {
				return err
			}
			was := len(profile.Photo)
			profile.Photo = generated
			if err := s.SaveProfile(*profile); err != nil {
				return fmt.Errorf("the profile could not be saved with a generated picture: %w", err)
			}
			log.Printf("[identity-agent-core] the profile's picture (%d bytes as kept) was replaced by a generated one: %v", was, why)
		}
	}
	contacts, err := s.GetContacts()
	if err != nil {
		return fmt.Errorf("the contacts could not be read to check their pictures: %w", err)
	}
	for _, contact := range contacts {
		if contact.Photo == "" {
			continue
		}
		why := avatar.CheckDataURI(contact.Photo)
		if why == nil {
			continue
		}
		was := len(contact.Photo)
		contact.Photo = ""
		if err := s.SaveContact(contact); err != nil {
			return fmt.Errorf("the contact %s could not be saved without its picture: %w", contact.AID, err)
		}
		log.Printf("[identity-agent-core] the picture of contact %s (%d bytes as kept) was cleared: %v", contact.AID, was, why)
	}
	return nil
}
