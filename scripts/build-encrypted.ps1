<#
.SYNOPSIS
  Studio Gansa AES-256-GCM Binder Portfolio Builder & Decryptor.
  Compatible with browser Web Crypto PBKDF2-SHA256 (150,000 iterations) + AES-256-GCM.
#>
param(
  [Parameter(Mandatory=$true)][ValidateSet("encrypt-index","encrypt-concept","decrypt-index")][string]$Mode,
  [Parameter(Mandatory=$true)][string]$InputPath,
  [Parameter(Mandatory=$true)][string]$OutputPath,
  [Parameter(Mandatory=$true)][string]$Username,
  [Parameter(Mandatory=$true)][string]$Password,
  [string]$GateTemplatePath = ""
)
if ([string]::IsNullOrWhiteSpace($GateTemplatePath)) {
  $GateTemplatePath = Join-Path $PSScriptRoot "gate-template.html"
}

$csharp = @"
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

public static class SgAesGcm
{
    [StructLayout(LayoutKind.Sequential)]
    private struct BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO
    {
        public int cbSize;
        public int dwInfoVersion;
        public IntPtr pbNonce;
        public int cbNonce;
        public IntPtr pbAuthData;
        public int cbAuthData;
        public IntPtr pbTag;
        public int cbTag;
        public IntPtr pbMacContext;
        public int cbMacContext;
        public int cbAAD;
        public long cbData;
        public int dwFlags;
    }

    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int BCryptOpenAlgorithmProvider(out IntPtr phAlgorithm, string pszAlgId, string pszImplementation, uint dwFlags);
    [DllImport("bcrypt.dll")]
    private static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);
    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int BCryptSetProperty(IntPtr hObject, string pszProperty, byte[] pbInput, int cbInput, uint dwFlags);
    [DllImport("bcrypt.dll")]
    private static extern int BCryptGenerateSymmetricKey(IntPtr hAlgorithm, out IntPtr phKey, IntPtr pbKeyObject, int cbKeyObject, byte[] pbSecret, int cbSecret, uint dwFlags);
    [DllImport("bcrypt.dll")]
    private static extern int BCryptDestroyKey(IntPtr hKey);
    [DllImport("bcrypt.dll")]
    private static extern int BCryptEncrypt(IntPtr hKey, byte[] pbInput, int cbInput, ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo, byte[] pbIV, int cbIV, byte[] pbOutput, int cbOutput, out int pcbResult, uint dwFlags);
    [DllImport("bcrypt.dll")]
    private static extern int BCryptDecrypt(IntPtr hKey, byte[] pbInput, int cbInput, ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo, byte[] pbIV, int cbIV, byte[] pbOutput, int cbOutput, out int pcbResult, uint dwFlags);

    public static byte[] DeriveKey(string passphrase, byte[] salt, int iterations)
    {
        using (var pbkdf2 = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(passphrase), salt, iterations, HashAlgorithmName.SHA256))
        {
            return pbkdf2.GetBytes(32);
        }
    }

    public static byte[] Encrypt(byte[] key, byte[] iv, byte[] plaintext)
    {
        IntPtr hAlg = IntPtr.Zero, hKey = IntPtr.Zero;
        byte[] tag = new byte[16];
        GCHandle hNonce = GCHandle.Alloc(iv, GCHandleType.Pinned);
        GCHandle hTag = GCHandle.Alloc(tag, GCHandleType.Pinned);
        try
        {
            if (BCryptOpenAlgorithmProvider(out hAlg, "AES", null, 0) != 0) throw new Exception("BCryptOpenAlgorithmProvider failed");
            byte[] mode = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
            if (BCryptSetProperty(hAlg, "ChainingMode", mode, mode.Length, 0) != 0) throw new Exception("BCryptSetProperty failed");
            if (BCryptGenerateSymmetricKey(hAlg, out hKey, IntPtr.Zero, 0, key, key.Length, 0) != 0) throw new Exception("BCryptGenerateSymmetricKey failed");
            var authInfo = new BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO
            {
                cbSize = Marshal.SizeOf(typeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)),
                dwInfoVersion = 1,
                pbNonce = hNonce.AddrOfPinnedObject(),
                cbNonce = iv.Length,
                pbTag = hTag.AddrOfPinnedObject(),
                cbTag = tag.Length
            };
            byte[] cipher = new byte[plaintext.Length];
            int resultLen = 0;
            int status = BCryptEncrypt(hKey, plaintext, plaintext.Length, ref authInfo, null, 0, cipher, cipher.Length, out resultLen, 0);
            if (status != 0) throw new Exception("BCryptEncrypt failed: 0x" + status.ToString("X"));
            byte[] output = new byte[resultLen + tag.Length];
            Array.Copy(cipher, 0, output, 0, resultLen);
            Array.Copy(tag, 0, output, resultLen, tag.Length);
            return output;
        }
        finally
        {
            if (hNonce.IsAllocated) hNonce.Free();
            if (hTag.IsAllocated) hTag.Free();
            if (hKey != IntPtr.Zero) BCryptDestroyKey(hKey);
            if (hAlg != IntPtr.Zero) BCryptCloseAlgorithmProvider(hAlg, 0);
        }
    }

    public static byte[] Decrypt(byte[] key, byte[] iv, byte[] ciphertextWithTag)
    {
        int tagLen = 16;
        int cipherLen = ciphertextWithTag.Length - tagLen;
        byte[] cipher = new byte[cipherLen];
        byte[] tag = new byte[tagLen];
        Array.Copy(ciphertextWithTag, 0, cipher, 0, cipherLen);
        Array.Copy(ciphertextWithTag, cipherLen, tag, 0, tagLen);
        IntPtr hAlg = IntPtr.Zero, hKey = IntPtr.Zero;
        GCHandle hNonce = GCHandle.Alloc(iv, GCHandleType.Pinned);
        GCHandle hTag = GCHandle.Alloc(tag, GCHandleType.Pinned);
        try
        {
            if (BCryptOpenAlgorithmProvider(out hAlg, "AES", null, 0) != 0) throw new Exception("BCryptOpenAlgorithmProvider failed");
            byte[] mode = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
            if (BCryptSetProperty(hAlg, "ChainingMode", mode, mode.Length, 0) != 0) throw new Exception("BCryptSetProperty failed");
            if (BCryptGenerateSymmetricKey(hAlg, out hKey, IntPtr.Zero, 0, key, key.Length, 0) != 0) throw new Exception("BCryptGenerateSymmetricKey failed");
            var authInfo = new BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO
            {
                cbSize = Marshal.SizeOf(typeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)),
                dwInfoVersion = 1,
                pbNonce = hNonce.AddrOfPinnedObject(),
                cbNonce = iv.Length,
                pbTag = hTag.AddrOfPinnedObject(),
                cbTag = tag.Length
            };
            byte[] plain = new byte[cipherLen];
            int resultLen = 0;
            int status = BCryptDecrypt(hKey, cipher, cipher.Length, ref authInfo, null, 0, plain, plain.Length, out resultLen, 0);
            if (status != 0) throw new Exception("BCryptDecrypt failed: 0x" + status.ToString("X"));
            Array.Resize(ref plain, resultLen);
            return plain;
        }
        finally
        {
            if (hNonce.IsAllocated) hNonce.Free();
            if (hTag.IsAllocated) hTag.Free();
            if (hKey != IntPtr.Zero) BCryptDestroyKey(hKey);
            if (hAlg != IntPtr.Zero) BCryptCloseAlgorithmProvider(hAlg, 0);
        }
    }
}
"@

Add-Type -TypeDefinition $csharp -Language CSharp
$passphrase = $Username.Trim().ToLower() + ":" + $Password

if ($Mode -eq "decrypt-index") {
  $html = [System.IO.File]::ReadAllText($InputPath, [System.Text.Encoding]::UTF8)
  $m = [regex]::Match($html, '<script id="sg-encrypted-payload" type="application/json">(.*?)</script>', [System.Text.RegularExpressions.RegexOptions]::Singleline)
  if (-not $m.Success) { throw "Encrypted payload script tag not found" }
  $json = $m.Groups[1].Value | ConvertFrom-Json
  $key = [SgAesGcm]::DeriveKey($passphrase, [Convert]::FromBase64String($json.salt), [int]$json.iter)
  $plain = [SgAesGcm]::Decrypt($key, [Convert]::FromBase64String($json.iv), [Convert]::FromBase64String($json.ct))
  [System.IO.File]::WriteAllBytes($OutputPath, $plain)
  Write-Output "Decrypted $($plain.Length) bytes to $OutputPath"
} else {
  $plain = [System.IO.File]::ReadAllBytes($InputPath)
  $salt = New-Object byte[] 16
  $iv = New-Object byte[] 12
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($iv)
  $iter = 150000
  $key = [SgAesGcm]::DeriveKey($passphrase, $salt, $iter)
  $ct = [SgAesGcm]::Encrypt($key, $iv, $plain)
  $payloadJson = '{"salt":"' + [Convert]::ToBase64String($salt) + '","iv":"' + [Convert]::ToBase64String($iv) + '","iter":' + $iter + ',"ct":"' + [Convert]::ToBase64String($ct) + '"}'

  if ($Mode -eq "encrypt-concept") {
    [System.IO.File]::WriteAllText($OutputPath, $payloadJson, (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Encrypted concept payload ($($plain.Length) bytes) -> $OutputPath"
  } else {
    $gate = [System.IO.File]::ReadAllText($GateTemplatePath, [System.Text.Encoding]::UTF8)
    $finalHtml = $gate.Replace('{{ENCRYPTED_PAYLOAD}}', $payloadJson)
    [System.IO.File]::WriteAllText($OutputPath, $finalHtml, (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Built encrypted index.html ($($plain.Length) plain bytes -> $($finalHtml.Length) chars)"
  }
}
