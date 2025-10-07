import connectDB from "@/config/database";
import User from "@/models/User";
import GoogleProvider from "next-auth/providers/google";
import CredentialsProvider from "next-auth/providers/credentials";
import bcrypt from "bcryptjs";

export const authOptions = {
  providers: [
    // --- Google Sign In ---
    GoogleProvider({
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      authorization: {
        params: {
          prompt: "consent",
          access_type: "offline",
          response_type: "code",
        },
      },
    }),

    // --- Email + Password Login ---
    CredentialsProvider({
      name: "Credentials",
      credentials: {
        email: { label: "Email", type: "email", placeholder: "you@example.com" },
        password: { label: "Password", type: "password" },
      },
      async authorize(credentials) {
        await connectDB();

        const user = await User.findOne({ email: credentials.email });
        if (!user) {
          throw new Error("No user found with this email");
        }

        if (!user.password) {
          throw new Error("Account created with Google. Please sign in using Google.");
        }

        const isValid = await bcrypt.compare(credentials.password, user.password);
        if (!isValid) {
          throw new Error("Invalid password");
        }

        return user;
      },
    }),
  ],

  callbacks: {
    // 🔹 Handle Google Sign-In and auto-create user
    async signIn({ user, account, profile }) {
      await connectDB();

      if (account.provider === "google") {
        const existingUser = await User.findOne({ email: profile.email });

        if (!existingUser) {
          const username = profile.name.slice(0, 20);

          await User.create({
            email: profile.email,
            username,
            image: profile.picture,
          });
        }
      }
      return true;
    },

    // 🔹 Attach user ID to session
    async session({ session }) {
      const user = await User.findOne({ email: session.user.email });
      if (user) session.user.id = user._id.toString();
      return session;
    },
  },

  session: { strategy: "jwt" },
  pages: { signIn: "/signin" },
};
