package service

import (
	"golang.org/x/sys/windows"
)

// dataDirACL leaves the data folder to the service (SYSTEM) and
// administrators. Everyone else may open the folder but not the files in
// it: the history says where every program went. Nothing is inherited from
// ProgramData, where any user may create files: a program without admin
// rights must not plant a list, a catalog or a settings file there.
const dataDirACL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FRFX;;;BU)"

// endpointACL is api.json's: the app, which runs as the user, reads it to
// find the service.
const endpointACL = "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"

// shareEndpoint puts endpointACL on a file (engine.Options.ShareEndpoint).
func shareEndpoint(path string) error {
	sd, err := windows.SecurityDescriptorFromString(endpointACL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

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
