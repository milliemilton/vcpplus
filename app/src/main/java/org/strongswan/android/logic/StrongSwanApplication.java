/*
 * Copyright (C) 2023 Relution GmbH
 * Copyright (C) 2014-2025 Tobias Brunner
 *
 * Copyright (C) secunet Security Networks AG
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

package org.strongswan.android.logic;

import android.app.Application;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import org.strongswan.android.data.DatabaseHelper;
import org.strongswan.android.security.LocalCertificateKeyStoreProvider;

import java.security.Security;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import androidx.core.os.HandlerCompat;

/**
 * Vendored, reduced version of upstream strongSwan Android 2.7.0
 * StrongSwanApplication: managed-configuration / managed-certificate
 * machinery removed (this app does not use it); context, database helper,
 * executor and handler accessors kept with upstream signatures.
 * Initialised reflectively by StrongSwanBootstrap (init(Context)) because
 * the host app uses its own Application class.
 */
public class StrongSwanApplication extends Application
{
	private static Context mContext;
	private static StrongSwanApplication mInstance;

	private final ExecutorService mExecutorService = Executors.newFixedThreadPool(4);
	private final Handler mMainHandler = HandlerCompat.createAsync(Looper.getMainLooper());

	private DatabaseHelper mDatabaseHelper;

	static
	{
		Security.addProvider(new LocalCertificateKeyStoreProvider());
		System.loadLibrary("androidbridge");
	}

	/** Vendored addition: initialise statics without being the app Application. */
	public static synchronized void init(Context context)
	{
		if (mInstance == null)
		{
			mInstance = new StrongSwanApplication();
		}
		if (mContext == null)
		{
			mContext = context.getApplicationContext();
		}
		if (mInstance.mDatabaseHelper == null)
		{
			mInstance.mDatabaseHelper = new DatabaseHelper(mContext);
		}
	}

	@Override
	public void onCreate()
	{
		super.onCreate();
		init(this);
	}

	public static Context getContext()
	{
		return mContext;
	}

	public static StrongSwanApplication getInstance()
	{
		return mInstance;
	}

	public Executor getExecutor()
	{
		return mExecutorService;
	}

	public Handler getHandler()
	{
		return mMainHandler;
	}

	public DatabaseHelper getDatabaseHelper()
	{
		return mDatabaseHelper;
	}
}
