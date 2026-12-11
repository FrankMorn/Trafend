package service

import (
	"golang.org/x/sys/windows"
)

// dataDirACL lets the service (SYSTEM) and administrators change the data
// folder and everyone else only read it, nothing inherited from
// ProgramData, where any user may create files: a program without
// admin rights must not plant a list, a catalog or a settings file there.
const dataDirACL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"

// secureDataDir puts dataDirACL on dir and everything in it, and makes
// the administrators its owner: a folder someone created before Trafend
// was installed is theirs otherwise, and its owner can change its access
// back. Taking ownership needs the service's rights; without them only
// the access is set.
func secureDataDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BA" + dataDirACL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	const info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info|windows.OWNER_SECURITY_INFORMATION,
		owner, nil, dacl, nil); err == nil {
		return nil
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
}
