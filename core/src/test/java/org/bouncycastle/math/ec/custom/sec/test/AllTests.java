package org.bouncycastle.math.ec.custom.sec.test;

import junit.framework.Test;
import junit.framework.TestSuite;

public class AllTests
{
    public static void main (String[] args)
    {
        junit.textui.TestRunner.run(suite());
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("Custom SEC field tests");

        suite.addTestSuite(SecP256R1FieldTest.class);
        suite.addTestSuite(SecP384R1FieldTest.class);

        return suite;
    }
}
