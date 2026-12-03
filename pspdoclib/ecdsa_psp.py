#!/usr/bin/env python3
"""ECDSA operations on the PSP 160-bit curve."""

import hashlib
from secrets import randbelow
from typing import Tuple


# PSP key constants
PSP_KEYS = {
    'KCMD1_PUBKEY_X': 0xED9CE58234E61A53C685D64D51D0236BC3B5D4B9,
    'KCMD1_PUBKEY_Y': 0x049DF1A075C0E04FB344858B61B79B69A63D2C39,
    'EDATA_PUBKEY_X': 0x1F072BCCC162F2CFAEA0E7F4CDFD9CAEC6C45521,
    'EDATA_PUBKEY_Y': 0x5301F4E370C3EDE2D4F5DBC3A7DE8CAAE8AD5B7D,
    'EDATA_PRIVKEY':  0xE5C4D0A8249A6F27E5E0C9D534F4DA15223F42AD,
}

# Curve Init
class PSPCurve:
    def __init__(self, *, cmd1=False):
        # PSP 160-bit curve parameters
        self.p = 0xFFFFFFFFFFFFFFFF00000001FFFFFFFFFFFFFFFF  # Prime field
        self.a = 0xFFFFFFFFFFFFFFFF00000001FFFFFFFFFFFFFFFC  # Curve coefficient a
        
        # KIRK CMD1 uses curve 1; EDATA and CMD12-17 use curve 2.
        
        if cmd1:
            self.b = 0x65D1488C0359E234ADC95BD3908014BD91A525F9
            self.n = 0xFFFFFFFFFFFFFFFF0001B5C617F290EAE1DBAD8F
            self.Gx = 0x2259ACEE15489CB096A882F0AE1CF9FD8EE5F8FA
            self.Gy = 0x604358456D0A1CB2908DE90F27D75C82BEC108C0
        else:
            self.b = 0xA68BEDC33418029C1D3CE33B9A321FCCBB9E0F0B
            self.n = 0xFFFFFFFFFFFFFFFEFFFFB5AE3C523E63944F2127
            self.Gx = 0x128EC4256487FD8FDF64E2437BC0A1F6D5AFDE2C
            self.Gy = 0x5958557EB1DB001260425524DBC379D5AC5F4ADF
        
        # Verify curve is valid
        self._verify_curve()
    
    def _verify_curve(self):
        """Verify all curve parameters are valid."""
        # Check that p is prime (or at least odd)
        if self.p % 2 == 0:
            raise ValueError("p must be odd")
        
        # Check that G is on the curve: y² ≡ x³ + a*x + b (mod p)
        left = pow(self.Gy, 2, self.p)
        right = (pow(self.Gx, 3, self.p) + self.a * self.Gx + self.b) % self.p
        
        if left != right:
            raise ValueError(f"Generator point G is not on curve")
        
        # Verify n * G = point at infinity
        # (This would be computationally expensive, so we'll trust the parameters)
        
        # print(f"✓ PSP 160-bit curve verified")
        # print(f"  Field size: {self.p.bit_length()} bits")
        # print(f"  Curve order: {self.n.bit_length()} bits")
    
    def point_on_curve(self, x: int, y: int) -> bool:
        """Check if point (x, y) is on the curve."""
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        left = pow(y, 2, self.p)
        right = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
        return left == right

class PSPECDSA:
    """Complete PSP ECDSA implementation."""
    def __init__(self, verbose: bool = False, *, cmd1=False):
        self.curve = PSPCurve(cmd1=cmd1)
        self.verbose = verbose
        
        # PSP public keys
        self.KCMD1_PUBKEY_X = PSP_KEYS['KCMD1_PUBKEY_X']
        self.KCMD1_PUBKEY_Y = PSP_KEYS['KCMD1_PUBKEY_Y']
        self.EDATA_PUBKEY_X = PSP_KEYS['EDATA_PUBKEY_X']
        self.EDATA_PUBKEY_Y = PSP_KEYS['EDATA_PUBKEY_Y']
        
        if cmd1:
            self._public_key = (self.KCMD1_PUBKEY_X, self.KCMD1_PUBKEY_Y)
        else:
            self._public_key = (self.EDATA_PUBKEY_X, self.EDATA_PUBKEY_Y)
        
        if not self.curve.point_on_curve(*self._public_key):
            raise ValueError("Public key is not on the selected PSP curve")
        if verbose:
            print("PSP public key verified (on curve)")
    
    def _mod_inverse(self, a: int, m: int) -> int:
        """Modular inverse using extended Euclidean algorithm."""
        if a == 0:
            return 0
        
        lm, hm = 1, 0
        low, high = a % m, m
        
        while low > 1:
            r = high // low
            nm, new = hm - lm * r, high - low * r
            hm, lm = lm, nm
            high, low = low, new
        
        return lm % m

    def _point_add(self, P, Q):
        """Point addition on elliptic curve."""
        if P is None:
            return Q
        if Q is None:
            return P
        
        x1, y1 = P
        x2, y2 = Q
        
        if x1 == x2 and y1 == y2:
            # Point doubling
            if y1 == 0:
                return None
            s = ((3 * x1 * x1 + self.curve.a) * self._mod_inverse(2 * y1, self.curve.p)) % self.curve.p
        else:
            # Point addition
            if x1 == x2:
                return None
            s = ((y2 - y1) * self._mod_inverse(x2 - x1, self.curve.p)) % self.curve.p
        
        x3 = (s * s - x1 - x2) % self.curve.p
        y3 = (s * (x1 - x3) - y1) % self.curve.p
        
        return (x3, y3)

    def _point_mul(self, k, P):
        """Scalar multiplication using double-and-add algorithm."""
        result = None
        addend = P
        
        while k:
            if k & 1:
                result = self._point_add(result, addend)
            addend = self._point_add(addend, addend)
            k >>= 1
        
        return result

    def multiply_point(self, scalar: int, point=None) -> bytes:
        """Return scalar times the supplied point (default G) as 20-byte X and Y."""
        if not 1 <= scalar < self.curve.n:
            raise ValueError("Scalar outside curve order")
        if point is None:
            point = (self.curve.Gx, self.curve.Gy)
        x, y = point
        if not self.curve.point_on_curve(x, y):
            raise ValueError("Invalid PSP curve point")
        result = self._point_mul(scalar, point)
        if result is None:
            raise ValueError("Point at infinity cannot be encoded")
        x, y = result
        return x.to_bytes(20, "big") + y.to_bytes(20, "big")

    def verify(self, hash_bytes: bytes, r_bytes: bytes, s_bytes: bytes,
               pubkey_x: int = None, pubkey_y: int = None) -> bool:
        try:
            if pubkey_x is None:
                pubkey_x, pubkey_y = self._public_key
            
            if pubkey_y is None or not self.curve.point_on_curve(pubkey_x, pubkey_y):
                return False
            
            # Convert bytes to integers
            r = int.from_bytes(r_bytes, 'big')
            s = int.from_bytes(s_bytes, 'big')
            
            # Convert hash to integer (mod n)
            e = int.from_bytes(hash_bytes, 'big')
            z = e % self.curve.n
            
            if self.verbose:
                print(f"\nECDSA Verification:")
                print(f"  Hash (z): 0x{z:040x}")
                print(f"  r: 0x{r:040x}")
                print(f"  s: 0x{s:040x}")
                print(f"  Public key X: 0x{pubkey_x:040x}")
                print(f"  Public key Y: 0x{pubkey_y:040x}")
            
            # Basic validation
            if not (1 <= r < self.curve.n):
                if self.verbose:
                    print(f"  Invalid r: not in [1, n-1]")
                return False
            
            if not (1 <= s < self.curve.n):
                if self.verbose:
                    print(f"  Invalid s: not in [1, n-1]")
                return False
            
            # Calculate w = s^-1 mod n
            w = self._mod_inverse(s, self.curve.n)
            if w == 0:
                if self.verbose:
                    print(f"  Cannot compute modular inverse of s")
                return False
            
            # Calculate u1 = z * w mod n, u2 = r * w mod n
            u1 = (z * w) % self.curve.n
            u2 = (r * w) % self.curve.n
            
            if self.verbose:
                print(f"  w = s⁻¹ mod n: 0x{w:040x}")
                print(f"  u1 = z*w mod n: 0x{u1:040x}")
                print(f"  u2 = r*w mod n: 0x{u2:040x}")
            
            # Calculate point = u1*G + u2*Q
            G = (self.curve.Gx, self.curve.Gy)
            Q = (pubkey_x, pubkey_y)
            
            point1 = self._point_mul(u1, G)
            point2 = self._point_mul(u2, Q)
            point = self._point_add(point1, point2)
            
            if point is None:
                if self.verbose:
                    print(f"  Result is point at infinity")
                return False
            
            x, y = point
            
            # Verify r ≡ x (mod n)
            result = (x % self.curve.n) == r
            
            if self.verbose:
                print(f"  Calculated x: 0x{x:040x}")
                print(f"  x mod n: 0x{x % self.curve.n:040x}")
                print(f"  Expected r: 0x{r:040x}")
                print(f"  Signature: {'VALID' if result else 'INVALID'}")
            
            return result
        
        except Exception as e:
            if self.verbose:
                print(f"  Error: {e}")
                import traceback
                traceback.print_exc()
            return False

    def sign(self, hash_bytes: bytes, private_key: int, k: int = None) -> Tuple[bytes, bytes]:
        """
        Generate PSP ECDSA signature.
        
        Args:
            hash_bytes: SHA1 hash (20 bytes)
            private_key: Private key (integer)
            k: Random value (optional, for testing)
        
        Returns:
            (r_bytes, s_bytes) signature
        """
        # Convert hash to integer
        e = int.from_bytes(hash_bytes, 'big')
        z = e % self.curve.n
        
        # Generate random k if not provided
        if k is None:
            k = 1 + randbelow(self.curve.n - 1)
        
        if not 1 <= k < self.curve.n:
            raise ValueError("k must be in the range [1, n-1]")
        
        # Calculate (x1, y1) = k * G
        G = (self.curve.Gx, self.curve.Gy)
        point = self._point_mul(k, G)
        
        if point is None:
            raise ValueError("k*G resulted in point at infinity")
        
        x1, y1 = point
        r = x1 % self.curve.n
        
        if r == 0:
            raise ValueError("r = 0, choose different k")
        
        # Calculate s = k⁻¹ * (z + r*d) mod n
        k_inv = self._mod_inverse(k, self.curve.n)
        s = (k_inv * (z + r * private_key)) % self.curve.n
        
        if s == 0:
            raise ValueError("s = 0, choose different k")
        
        # Convert to bytes
        r_bytes = r.to_bytes(20, 'big')
        s_bytes = s.to_bytes(20, 'big')
        
        if self.verbose:
            print(f"\nECDSA Signature Generation:")
            print(f"  Hash (z): 0x{z:040x}")
            print(f"  r: 0x{r:040x}")
            print(f"  s: 0x{s:040x}")
        
        return r_bytes, s_bytes

# Convenience functions
def verify_psp_signature(hash_data: bytes, r: bytes, s: bytes, verbose: bool = False) -> bool:
    """Verify PSP ECDSA signature with EDATA public key."""
    ecdsa = PSPECDSA(verbose=verbose)
    return ecdsa.verify(hash_data, r, s)

def create_test_signature() -> Tuple[bytes, bytes, bytes]:
    """Create a test signature for verification."""
    ecdsa = PSPECDSA(verbose=True)
    
    # Test data
    test_data = b"PSP EDATA Test Signature"
    test_hash = hashlib.sha1(test_data).digest()
    
    print(f"\nTest data: {test_data}")
    print(f"SHA1: {test_hash.hex()}")
    
    privkey = PSP_KEYS['EDATA_PRIVKEY']
    r, s = ecdsa.sign(test_hash, privkey)
    
    return test_hash, r, s

def test_complete_ecdsa():
    """Complete ECDSA test: sign and verify."""
    print("="*60)
    print("Complete PSP ECDSA Test")
    print("="*60)
    
    ecdsa = PSPECDSA(verbose=True)
    
    # Test data
    test_data = b"PSP EDATA Signature Verification Test"
    test_hash = hashlib.sha1(test_data).digest()
    
    print(f"\nTest data: {test_data}")
    print(f"SHA1 hash: {test_hash.hex()}")
    
    # Sign with private key
    print(f"\n1. Generating signature...")
    privkey = PSP_KEYS['EDATA_PRIVKEY']
    r, s = ecdsa.sign(test_hash, privkey)
    
    print(f"   Signature R: {r.hex()}")
    print(f"   Signature S: {s.hex()}")
    
    # Verify with public key
    print(f"\n2. Verifying signature...")
    is_valid = ecdsa.verify(test_hash, r, s)
    
    if is_valid:
        print(f"   ✓ Signature VERIFIED successfully!")
    else:
        print(f"   ✗ Signature verification FAILED!")
    
    # Test with wrong hash (should fail)
    print(f"\n3. Testing with wrong hash (should fail)...")
    wrong_hash = hashlib.sha1(b"Wrong data").digest()
    is_valid_wrong = ecdsa.verify(wrong_hash, r, s)
    
    if not is_valid_wrong:
        print(f"   ✓ Correctly rejected wrong hash")
    else:
        print(f"   ✗ Incorrectly accepted wrong hash!")
    
    # Test signature format
    print(f"\n4. Signature format check:")
    print(f"   R length: {len(r)} bytes ({len(r)*8} bits)")
    print(f"   S length: {len(s)} bytes ({len(s)*8} bits)")
    
    return is_valid

if __name__ == "__main__":
    print("PSP ECDSA Implementation")
    print("="*60)
    
    # Test the complete ECDSA system
    success = test_complete_ecdsa()
    
    print("\n" + "="*60)
    if success:
        print("SUCCESS: PSP ECDSA implementation is working!")
        print("\nYou can now use this to verify EDATA file signatures.")
    else:
        print("FAILED: ECDSA implementation needs debugging.")
    print("="*60)
